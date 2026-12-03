#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include "verified_runtime.h"

namespace fs = std::filesystem;

namespace {
struct Handle {
    HANDLE h = nullptr;
    Handle() = default;
    explicit Handle(HANDLE value) : h(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(std::exchange(other.h, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { reset(); h = std::exchange(other.h, nullptr); }
        return *this;
    }
    ~Handle() { reset(); }
    void reset() {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = nullptr;
    }
};

void check(bool ok, const char* operation) {
    if (!ok) throw std::runtime_error(std::string(operation) + " (Windows error " + std::to_string(GetLastError()) + ")");
}
std::wstring wide(const std::string& text) {
    int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, nullptr, 0);
    if (!size) return L"Appa could not start.";
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, result.data(), size);
    result.pop_back();
    return result;
}
std::string json_path(const fs::path& path) {
    auto text = path.u8string();
    std::string result = "\"";
    for (unsigned char c : text) {
        if (c < 32) throw std::runtime_error("A profile path contains an unsupported character.");
        if (c == '\\' || c == '"') result += '\\';
        result += static_cast<char>(c);
    }
    return result + "\"";
}
fs::path executable_dir() {
    std::wstring name(32768, L'\0');
    auto n = GetModuleFileNameW(nullptr, name.data(), static_cast<DWORD>(name.size()));
    check(n && n < name.size(), "Locate launcher");
    name.resize(n);
    return fs::path(name).parent_path();
}
std::wstring unique_leaf(const wchar_t* prefix) {
    unsigned char bytes[16]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("Windows could not create a private session identifier.");
    std::wstring result(prefix);
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (auto b : bytes) { result += digits[b >> 4]; result += digits[b & 15]; }
    return result;
}
fs::path known_folder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p))) throw std::runtime_error("Cannot locate the Windows user directories.");
    fs::path result(p);
    CoTaskMemFree(p);
    return result;
}
// Only remove the fresh directory created for this launch. Pin each directory
// while enumerating children; a reparse point is unlinked without traversal.
bool remove_owned_tree(const fs::path& dir) {
    Handle locked(CreateFileW(dir.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (locked.h == INVALID_HANDLE_VALUE) {
        const auto error=GetLastError();
        return error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(locked.h, &info)) return false;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        std::error_code ec;
        fs::directory_iterator it(dir, ec), end;
        while (!ec && it != end) {
            if (!remove_owned_tree(it->path())) return false;
            it.increment(ec);
        }
        if (ec) return false;
    }
    locked.reset();
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return RemoveDirectoryW(dir.c_str()) != FALSE;
    return DeleteFileW(dir.c_str()) != FALSE;
}
struct Scratch {
    fs::path path;
    std::wstring prefix;
    Scratch(const fs::path& parent, const wchar_t* label) : prefix(label) {
        const auto leaf = unique_leaf(label);
        path = create_private_directory(parent, leaf);
        if (path != parent/leaf) throw std::runtime_error("Unexpected private session path.");
    }
    bool cleanup() noexcept {
        try {
            if (path.empty()) return true;
            if (path.filename().wstring().rfind(prefix,0)!=0) return false;
            for (unsigned i=0; i<8; ++i) {
                if (remove_owned_tree(path)) { path.clear(); return true; }
                Sleep(60u*(i+1));
            }
        } catch(...) {}
        return false;
    }
    ~Scratch() { cleanup(); }
};
void require_standard_user() {
    HANDLE raw{};
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)!=FALSE, "Check user token");
    Handle token(raw);
    TOKEN_ELEVATION e{}; DWORD n{};
    check(GetTokenInformation(token.h, TokenElevation, &e, sizeof(e), &n)!=FALSE, "Check privilege level");
    if (e.TokenIsElevated) throw std::runtime_error("Open Appa from a standard Windows session. Browsing with administrator privileges is disabled.");
}
void status(const std::string& line) {
    DWORD n{};
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h,line.data(),static_cast<DWORD>(line.size()),&n,nullptr);
}

// Keep the caller's proxy configuration out of generic network clients. Only
// the resolver service consumes these names and removes them before spawning workers.
void resolver_setting(std::vector<std::wstring>& values, const wchar_t* source,
                      const wchar_t* destination, const wchar_t* punctuation) {
    wchar_t value[4097]{};
    SetLastError(ERROR_SUCCESS);
    const DWORD length=GetEnvironmentVariableW(source,value,static_cast<DWORD>(std::size(value)));
    const DWORD error=length?ERROR_SUCCESS:GetLastError();
    if (error==ERROR_ENVVAR_NOT_FOUND) return;
    const bool valid=error==ERROR_SUCCESS && length<std::size(value) &&
        std::all_of(value,value+length,[punctuation](wchar_t c) {
            return (c>=L'A' && c<=L'Z') || (c>=L'a' && c<=L'z') || (c>=L'0' && c<=L'9') ||
                   std::wcschr(punctuation,c)!=nullptr;
        });
    // A malformed setting blocks the override. Never pass credentials or
    // control characters to a child or include the original value in an error.
    values.push_back(std::wstring(destination)+L"="+(valid?value:L"!"));
}

// Construct a fresh environment. In particular Electron, Node, Python and
// Windows diagnostic injection options are never forwarded from the caller.
std::vector<wchar_t> child_environment(const fs::path& temp, bool resolver_service) {
    wchar_t sys[MAX_PATH]{}, win[MAX_PATH]{};
    check(GetSystemDirectoryW(sys,MAX_PATH)!=0 && GetWindowsDirectoryW(win,MAX_PATH)!=0, "Locate system directories");
    std::vector<std::wstring> values{
        L"APPDATA="+known_folder(FOLDERID_RoamingAppData).wstring(), L"ELECTRON_NO_ATTACH_CONSOLE=1",
        L"LOCALAPPDATA="+known_folder(FOLDERID_LocalAppData).wstring(),
        L"PATH="+std::wstring(sys), L"ProgramData="+known_folder(FOLDERID_ProgramData).wstring(),
        L"ProgramFiles="+known_folder(FOLDERID_ProgramFilesX64).wstring(),
        L"SystemDrive="+fs::path(win).root_name().wstring(), L"SystemRoot="+std::wstring(win),
        L"TEMP="+temp.wstring(), L"TMP="+temp.wstring(),
        L"USERPROFILE="+known_folder(FOLDERID_Profile).wstring(),L"WINDIR="+std::wstring(win)
    };
    if (resolver_service) {
        resolver_setting(values,L"HTTPS_PROXY",L"APPA_RESOLVER_PROXY",L".-:/[]");
        resolver_setting(values,L"NO_PROXY",L"APPA_RESOLVER_BYPASS",L".-:/[],* ");
        std::sort(values.begin(),values.end(),[](const auto& a,const auto& b) {
            return _wcsicmp(a.c_str(),b.c_str())<0;
        });
    }
    std::vector<wchar_t> result;
    for (const auto& v:values) { result.insert(result.end(),v.begin(),v.end()); result.push_back(L'\0'); }
    result.push_back(L'\0');
    return result;
}
std::wstring quote(const std::wstring& value) {
    // All arguments are fixed strings or constructed absolute Windows paths.
    if (value.find(L'"') != std::wstring::npos || (!value.empty() && value.back()==L'\\'))
        throw std::runtime_error("Invalid launch argument.");
    return L"\"" + value + L"\"";
}
Handle make_job() {
    Handle job(CreateJobObjectW(nullptr,nullptr));
    check(job.h!=nullptr,"Create process job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits))!=FALSE,"Secure process job");
    return job;
}
struct Child {
    Handle process, input, output;
};
struct Attributes {
    std::vector<char> memory;
    PPROC_THREAD_ATTRIBUTE_LIST value=nullptr;
    Attributes() {
        SIZE_T size{};
        InitializeProcThreadAttributeList(nullptr,3,0,&size);
        check(size>0,"Size process attributes");
        memory.resize(size);
        value=reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(memory.data());
        check(InitializeProcThreadAttributeList(value,3,0,&size)!=FALSE,"Initialize process attributes");
    }
    ~Attributes() { DeleteProcThreadAttributeList(value); }
};
Child start_child(const fs::path& exe, const std::vector<std::wstring>& args,
                  HANDLE job, std::vector<wchar_t>& environment) {
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    Handle in_read,in_write,out_read,out_write;
    check(CreatePipe(&in_read.h,&in_write.h,&sa,65536)!=FALSE,"Create input pipe");
    check(CreatePipe(&out_read.h,&out_write.h,&sa,65536)!=FALSE,"Create output pipe");
    check(SetHandleInformation(in_write.h,HANDLE_FLAG_INHERIT,0)!=FALSE &&
          SetHandleInformation(out_read.h,HANDLE_FLAG_INHERIT,0)!=FALSE,"Limit pipe inheritance");
    Handle err(CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr));
    check(err.h!=INVALID_HANDLE_VALUE,"Open diagnostic sink");
    HANDLE inherited[]={in_read.h,out_write.h,err.h};
    Attributes attr;
    check(UpdateProcThreadAttribute(attr.value,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr)!=FALSE,"Restrict child handles");
    check(UpdateProcThreadAttribute(attr.value,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),nullptr,nullptr)!=FALSE,"Attach process job");
    // Apply these before either interpreter loads an imported DLL. Chromium's
    // JavaScript JIT and normal network/file reads do not load native images.
    DWORD64 imagePolicy = PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                          PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON |
                          PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON;
    check(UpdateProcThreadAttribute(attr.value,0,PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,&imagePolicy,
          sizeof(imagePolicy),nullptr,nullptr)!=FALSE,"Set child image-load protections");
    STARTUPINFOEXW si{};
    si.StartupInfo.cb=sizeof(si); si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=in_read.h; si.StartupInfo.hStdOutput=out_write.h; si.StartupInfo.hStdError=err.h;
    si.lpAttributeList=attr.value;
    std::wstring cmd=quote(exe.wstring());
    for (const auto& a:args) cmd+=L" "+quote(a);
    PROCESS_INFORMATION pi{};
    check(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,
          EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,
          environment.data(),exe.parent_path().c_str(),&si.StartupInfo,&pi)!=FALSE,"Start verified runtime");
    Handle thread(pi.hThread), process(pi.hProcess);
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY actual{};
    check(GetProcessMitigationPolicy(process.h,ProcessImageLoadPolicy,&actual,sizeof(actual))!=FALSE,
          "Read child image-load protections");
    if (!actual.NoRemoteImages || !actual.NoLowMandatoryLabelImages || !actual.PreferSystem32Images)
        throw std::runtime_error("Windows could not enforce Appa's child image-load protections.");
    return {std::move(process),std::move(in_write),std::move(out_read)};
}
void send_line(HANDLE pipe, const std::string& line) {
    DWORD count{};
    check(line.size()<32768 && WriteFile(pipe,line.data(),static_cast<DWORD>(line.size()),&count,nullptr)!=FALSE && count==line.size(),"Write startup settings");
}
std::string receive_line(Child& child, DWORD timeout, size_t limit, const char* component, bool skipEmpty=false) {
    const auto deadline=GetTickCount64()+timeout;
    std::string line;
    while (GetTickCount64()<deadline) {
        DWORD available=0;
        if (!PeekNamedPipe(child.output.h,nullptr,0,nullptr,&available,nullptr)) break;
        if (!available) {
            if (WaitForSingleObject(child.process.h,10)==WAIT_OBJECT_0) {
                if (!PeekNamedPipe(child.output.h,nullptr,0,nullptr,&available,nullptr) || !available) break;
            }
            continue;
        }
        char block[1024]; DWORD received=0;
        if (!ReadFile(child.output.h,block,std::min<DWORD>(available,sizeof(block)),&received,nullptr) || !received) break;
        line.append(block,received); SecureZeroMemory(block,sizeof(block));
        if (line.size()>limit || line.find('\0')!=std::string::npos) break;
        if(skipEmpty) {
            // On Windows the GUI runtime may attach its output stream by
            // emitting a blank line before the application writes its status.
            while(!line.empty() && (line.front()=='\n' || line.front()=='\r')) line.erase(0,1);
        }
        const auto end=line.find('\n');
        if (end!=std::string::npos) {
            if(end+1!=line.size()) break;
            if(end && line[end-1]=='\r') line.erase(end-1,1);
            return line;
        }
    }
    DWORD code=0;
    GetExitCodeProcess(child.process.h,&code);
    throw std::runtime_error(std::string(component)+" did not complete its startup check (process status "+std::to_string(code)+").");
}

int launch(const std::wstring& mode) {
    check(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=FALSE,"Set DLL search policy");
    check(SetDllDirectoryW(L"")!=FALSE,"Remove current directory from DLL search");
    auto install=executable_dir();
    if(mode==L"--verify") { verify_distribution(install); status("APPA_VERIFIED\n"); return 0; }
    require_standard_user();
    const bool network=mode==L"--network-test";
    const bool smoke=network||mode==L"--smoke-test", temporary=smoke||mode==L"--temporary";
    std::unique_ptr<Scratch> isolated;
    fs::path root;
    if(smoke) {
        wchar_t temp[32768]{};
        DWORD n=GetTempPathW(32768,temp);
        check(n && n<32768,"Locate temporary directory");
        isolated=std::make_unique<Scratch>(fs::path(temp),L"Appa-smoke-");
        root=isolated->path;
    } else root=user_root();
    auto runtime=std::make_unique<VerifiedRuntime>(install,root);
    Scratch session(root,L"run-");
    const auto base=temporary?session.path:root;
    const auto state=create_private_directory(base,L"state");
    const auto temp=create_private_directory(session.path,L"temp");
    const auto site=temporary?fs::path():create_private_directory(create_private_directory(root,L"sites"),L"personal");
    Handle profileLock;
    if(!temporary) {
        profileLock.h=CreateFileW((root/L"session.lock").c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(profileLock.h==INVALID_HANDLE_VALUE) throw std::runtime_error("Appa's saved profile is already open or unavailable. Switch to its existing window, or open a temporary session.");
    }
    auto service_env=child_environment(temp,true);
    auto job=make_job();
    auto service=start_child(runtime->path/L"python/python.exe",
        {L"-I",L"-B",L"-X",L"utf8",(runtime->path/L"app/launcher_service.py").wstring()},job.h,service_env);
    send_line(service.input.h,"{\"profile\":"+json_path(session.path)+",\"site_profile\":"+json_path(site)+
        ",\"state_dir\":"+json_path(state)+",\"smoke\":"+(smoke?"true":"false")+"}\n");
    auto bootstrap=receive_line(service,30000,16384,"Appa's local service");
    std::vector<std::wstring> browserArgs{L"-I",L"-B",L"-X",L"utf8",
        (runtime->path/L"app/desktop_browser.py").wstring()};
    if(network) browserArgs.emplace_back(L"--network-test");
    auto browser_env=child_environment(temp,false);
    auto browser=start_child(runtime->path/L"python/python.exe",browserArgs,job.h,browser_env);
    send_line(browser.input.h,bootstrap);
    SecureZeroMemory(bootstrap.data(),bootstrap.size());
    const auto ready=receive_line(browser,60000,256,"Chromium",true);
    if(ready.rfind("APPA_STAGE_FAILURE_",0)==0 && ready.size()<130 &&
       ready.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-\r\n")==std::string::npos)
        throw std::runtime_error(ready.substr(0,ready.size()-1));
    if(ready!=(network?"APPA_NETWORK_OK\n":smoke?"APPA_SMOKE_OK\n":"APPA_READY\n"))
        throw std::runtime_error("Chromium did not report the expected Appa window.");
    if(!smoke) status(ready);
    HANDLE children[]={browser.process.h,service.process.h};
    if(WaitForMultipleObjects(2,children,FALSE,smoke?15000:INFINITE)!=WAIT_OBJECT_0)
        throw std::runtime_error("The browser or its local service stopped unexpectedly.");
    DWORD result=1;
    check(GetExitCodeProcess(browser.process.h,&result)!=FALSE,"Read browser exit status");
    service.input.reset(); browser.input.reset();
    const auto graceful=WaitForSingleObject(service.process.h,5000);
    if(smoke && (result!=0 || graceful!=WAIT_OBJECT_0)) throw std::runtime_error("The startup test did not shut down cleanly.");
    if(result!=0) throw std::runtime_error("The browser exited unexpectedly.");
    job.reset();
    runtime.reset();
    if(!session.cleanup() || (isolated && !isolated->cleanup()))
        throw std::runtime_error("Windows could not remove all temporary Appa files. Check the Appa session directory before using temporary browsing again.");
    if(smoke) status(ready);
    return 0;
}
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int) {
    int argc=0;
    auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv) return 1;
    std::wstring mode=argc>=2?argv[1]:L"";
    LocalFree(argv);
    const bool unattended=mode==L"--verify" || mode==L"--smoke-test" || mode==L"--network-test";
    try {
        if(argc>2 || (!mode.empty() && !unattended && mode!=L"--temporary"))
            throw std::runtime_error("Supported modes are normal launch, --temporary, --verify, --smoke-test, and --network-test.");
        return launch(mode);
    } catch(const std::exception& error) {
        status(std::string("APPA_ERROR: ")+error.what()+"\n");
        if(!unattended) MessageBoxW(nullptr,wide(error.what()).c_str(),L"Appa Alpha 1",MB_OK|MB_ICONERROR);
        return 1;
    }
}
