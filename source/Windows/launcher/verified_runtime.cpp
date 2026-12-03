#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>
#include "verified_runtime.h"
#include "runtime_manifest.h"

namespace fs = std::filesystem;
namespace {
using Path = fs::path;
using std::wstring;
[[noreturn]] void fail(const char* reason) { throw std::runtime_error(reason); }
[[noreturn]] void winerr(const char* operation, DWORD code = GetLastError()) {
    throw std::system_error(static_cast<int>(code), std::system_category(), operation);
}
struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() { if (h != INVALID_HANDLE_VALUE && h) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(other.h) { other.h = INVALID_HANDLE_VALUE; }
};
struct LocalMem {
    void* p = nullptr;
    ~LocalMem() { if (p) LocalFree(static_cast<HLOCAL>(p)); }
    LocalMem() = default;
    LocalMem(const LocalMem&) = delete;
};
void safe_name(const wstring& s) {
    if (s.empty() || s == L"." || s == L".." || s.back() == L'.' || s.back() == L' ' ||
        s.find_first_of(L"\\/:*?\"<>|") != wstring::npos ||
        std::any_of(s.begin(),s.end(),[](wchar_t c){ return c < 32; })) fail("Invalid path component");
    wstring stem = s.substr(0,s.find(L'.'));
    std::transform(stem.begin(),stem.end(),stem.begin(),[](wchar_t c){ return std::towupper(c); });
    if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL" ||
        stem == L"CONIN$" || stem == L"CONOUT$" ||
        (stem.size()==4 && (stem.substr(0,3)==L"COM" || stem.substr(0,3)==L"LPT") &&
        (std::iswdigit(stem[3]) || stem[3]==L'\u00b9' || stem[3]==L'\u00b2' || stem[3]==L'\u00b3')))
        fail("Reserved path component");
}
Handle open_object(const Path& p, bool dir, bool read_data=false, bool read_acl=false,
                   bool sealed_dir=false, DWORD extra_access=0) {
    DWORD access = FILE_READ_ATTRIBUTES | (read_data ? GENERIC_READ : 0) |
                   (read_acl ? READ_CONTROL : 0) | extra_access;
    DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (dir ? FILE_FLAG_BACKUP_SEMANTICS : FILE_FLAG_SEQUENTIAL_SCAN);
    // Ancestors can have legitimate open write handles. Never allow a checked directory
    // to be renamed out from under us. Runtime files are locked against write and delete.
    DWORD share=FILE_SHARE_READ | (dir && !sealed_dir ? FILE_SHARE_WRITE : 0);
    HANDLE raw=INVALID_HANDLE_VALUE;
    for (unsigned attempt=0;;++attempt) {
        raw=CreateFileW(p.c_str(),access,share,nullptr,OPEN_EXISTING,flags,nullptr);
        if (raw!=INVALID_HANDLE_VALUE) break;
        const auto e=GetLastError();
        if (e!=ERROR_SHARING_VIOLATION || attempt==12) winerr("Open verified path",e);
        Sleep(25);
    }
    Handle out(raw);
    if (out.h==INVALID_HANDLE_VALUE) winerr("Open verified path");
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(out.h,&info)) winerr("Read verified path metadata");
    if (GetFileType(out.h)!=FILE_TYPE_DISK || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)!=dir || (!dir && info.nNumberOfLinks!=1))
        fail("Unexpected object type, link or reparse point");
    return out;
}
std::vector<Handle> hold_chain(const Path& p) {
    const auto drive=p.root_name().native();
    if (!p.is_absolute() || drive.size()!=2 || !std::iswalpha(drive[0]) || drive[1]!=L':')
        fail("A local absolute drive path is required");
    std::vector<Handle> handles;
    Path current=p.root_path();
    handles.push_back(open_object(current,true));
    for (const auto& piece:p.relative_path()) {
        if (piece.empty()) continue; // GetTempPathW and other directory APIs include a trailing separator.
        safe_name(piece.native());
        current/=piece;
        handles.push_back(open_object(current,true));
    }
    return handles;
}
enum class AclKind { private_writable, private_sealed, engine_dir, engine_image, engine_data };
bool engine_member(const Path& rel) { return !rel.empty() && *rel.begin()==L"cef"; }
AclKind dir_acl(const Path& rel) { return engine_member(rel)?AclKind::engine_dir:AclKind::private_sealed; }
AclKind engine_file_acl(const Path& rel) {
    return rel.extension()==L".dll" || rel.extension()==L".exe" ? AclKind::engine_image : AclKind::engine_data;
}
struct Security {
    std::array<LocalMem,5> descriptors;
    std::vector<unsigned char> token_user;
    Security() {
        HANDLE raw=nullptr;
        if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)) winerr("Open current token");
        Handle token(raw);
        DWORD n=0;
        GetTokenInformation(token.h,TokenUser,nullptr,0,&n);
        if (!n) winerr("Size current user identity");
        token_user.resize(n);
        if (!GetTokenInformation(token.h,TokenUser,token_user.data(),n,&n)) winerr("Read current user identity");
        LPWSTR text=nullptr;
        if (!ConvertSidToStringSidW(sid(),&text)) winerr("Format current user identity");
        LocalMem sid_text; sid_text.p=text;
        auto build=[&](AclKind kind,const wchar_t* flags,const wchar_t* rights,const wchar_t* capability_rights) {
            wstring f(flags);
            wstring sddl=L"D:P(A;"+f+L";"+rights+L";;;"+text+L")(A;"+f+L";FA;;;SY)(A;"+f+L";FA;;;BA)";
            if (capability_rights) {
                // Deterministic Windows SID of Chromium's lpacChromeInstallFiles capability.
                // Add a non-inheritable rule only to individual manifest-listed CEF objects.
                sddl+=wstring(L"(A;;")+capability_rights+L";;;S-1-15-3-1024-2302894289-466761758-1166120688-1039016420-2430351297-4240214049-4028510897-3317428798)";
            }
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&descriptors[static_cast<size_t>(kind)].p,nullptr))
                winerr("Construct runtime ACL");
        };
        // DELETE permits removing a temporary cache after every deny-delete handle closes.
        // It grants neither write access to files nor permission to create a child.
        build(AclKind::private_writable,L"OICI",L"FA",nullptr);
        build(AclKind::private_sealed,L"OICI",L"FRFXSD",nullptr);
        build(AclKind::engine_dir,L"OICI",L"FRFXSD",L"FRFX");
        build(AclKind::engine_image,L"",L"FRFXSD",L"FRFX");
        build(AclKind::engine_data,L"",L"FRFXSD",L"FR");
    }
    PSID sid() const { return reinterpret_cast<const TOKEN_USER*>(token_user.data())->User.Sid; }
    void* descriptor(AclKind kind) const { return descriptors[static_cast<size_t>(kind)].p; }
    SECURITY_ATTRIBUTES attributes() const {
        return {sizeof(SECURITY_ATTRIBUTES),descriptor(AclKind::private_writable),FALSE};
    }
    void check(HANDLE h, AclKind kind) const {
        LocalMem actual;
        PSID owner=nullptr; PACL dacl=nullptr;
        DWORD rc=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                                 &owner,nullptr,&dacl,nullptr,&actual.p);
        if (rc!=ERROR_SUCCESS) winerr("Read private directory ACL",rc);
        if (!owner || !(EqualSid(owner,sid()) || IsWellKnownSid(owner,WinBuiltinAdministratorsSid) ||
                        IsWellKnownSid(owner,WinLocalSystemSid))) fail("Unexpected private directory owner");
        SECURITY_DESCRIPTOR_CONTROL control{}; DWORD rev=0;
        if (!GetSecurityDescriptorControl(actual.p,&control,&rev) || !(control&SE_DACL_PROTECTED) || !dacl)
            fail("Unexpected runtime ACL");
        BOOL present=FALSE,defaulted=FALSE; PACL expected=nullptr;
        if (!GetSecurityDescriptorDacl(descriptor(kind),&present,&expected,&defaulted) || !present || !expected)
            winerr("Read expected ACL");
        if (dacl->AceCount!=expected->AceCount) fail("Unexpected runtime access rule count");
        unsigned found=0;
        for (unsigned i=0;i<dacl->AceCount;++i) {
            void* a=nullptr;
            if (!GetAce(dacl,i,&a)) winerr("Read access rule");
            for (unsigned j=0;j<expected->AceCount;++j) {
                void* b=nullptr;
                if (!GetAce(expected,j,&b)) winerr("Read expected access rule");
                const auto size=static_cast<ACE_HEADER*>(a)->AceSize;
                if (size==static_cast<ACE_HEADER*>(b)->AceSize && !memcmp(a,b,size)) found|=(1u<<j);
            }
        }
        if (found!=(1u<<expected->AceCount)-1) fail("Runtime access rules changed");
    }
    void set(const Path& p, AclKind kind) const {
        PACL acl=nullptr; BOOL present=FALSE,def=FALSE;
        if (!GetSecurityDescriptorDacl(descriptor(kind),&present,&acl,&def)) winerr("Read ACL");
        const bool directory=kind!=AclKind::engine_image && kind!=AclKind::engine_data;
        auto locked=open_object(p,directory,false,true,false,WRITE_DAC);
        // The checked handle denies rename throughout this ACL update.
        DWORD rc=SetSecurityInfo(locked.h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|
            PROTECTED_DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr);
        if (rc!=ERROR_SUCCESS) winerr("Protect runtime object",rc);
    }
};
const Security& security() { static const Security s; return s; }
Path make_dir(const Path& parent,const Path& leaf,bool require_new=false) {
    safe_name(leaf.native());
    const Path p=parent/leaf;
    auto sa=security().attributes();
    if (!CreateDirectoryW(p.c_str(),&sa)) {
        auto e=GetLastError();
        if (require_new || e!=ERROR_ALREADY_EXISTS) winerr("Create private directory",e);
    }
    auto h=open_object(p,true,false,true);
    security().check(h.h,AclKind::private_writable);
    return p;
}
struct Layout {
    std::map<Path,const RuntimeFile*> files;
    std::set<Path> dirs;
    Layout() {
        const wstring id(kRuntimeId);
        if (id.empty() || id.size()>128 || id.find_first_not_of(L"0123456789abcdefABCDEF")!=wstring::npos)
            fail("Invalid runtime identifier");
        for (const auto& entry:kRuntimeFiles) {
            const Path p=Path(entry.name).make_preferred();
            if (p.has_root_path() || p.empty()) fail("Invalid runtime member");
            for (const auto& leaf:p) safe_name(leaf.native());
            if (!files.emplace(p,&entry).second) fail("Duplicate runtime file");
            for (Path parent=p.parent_path();!parent.empty();parent=parent.parent_path()) dirs.insert(parent);
            if (strlen(entry.sha256)!=64) fail("Invalid runtime digest");
        }
        if (files.empty()) fail("Empty runtime manifest");
    }
};
const Layout& layout() { static const Layout value; return value; }
struct Algorithm {
    BCRYPT_ALG_HANDLE h=nullptr;
    Algorithm() { if (BCryptOpenAlgorithmProvider(&h,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0) fail("Open SHA-256 provider"); }
    ~Algorithm() { if (h) BCryptCloseAlgorithmProvider(h,0); }
};
void verify_bytes(HANDLE input, const RuntimeFile& entry, HANDLE output=INVALID_HANDLE_VALUE) {
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(input,&size)) winerr("Read runtime size");
    if (static_cast<unsigned long long>(size.QuadPart)!=entry.size) fail("Runtime file size differs from manifest");
    static const Algorithm alg;
    struct Hash {
        BCRYPT_HASH_HANDLE h=nullptr;
        ~Hash(){if(h) BCryptDestroyHash(h);}
    } hash;
    if (BCryptCreateHash(alg.h,&hash.h,nullptr,0,nullptr,0,0)<0) fail("Initialize runtime hash");
    std::array<unsigned char,65536> buffer{};
    unsigned long long len=0;
    for (;;) {
        DWORD got=0;
        if (!ReadFile(input,buffer.data(),static_cast<DWORD>(buffer.size()),&got,nullptr)) winerr("Read runtime file");
        if (!got) break;
        len+=got;
        if (BCryptHashData(hash.h,buffer.data(),got,0)<0) fail("Hash runtime data");
        if (output!=INVALID_HANDLE_VALUE) {
            DWORD written=0;
            if (!WriteFile(output,buffer.data(),got,&written,nullptr) || written!=got) fail("Write runtime file");
        }
    }
    std::array<unsigned char,32> digest{};
    if (BCryptFinishHash(hash.h,digest.data(),32,0)<0) fail("Finish runtime digest");
    std::string hex;
    constexpr char chars[]="0123456789abcdef";
    for (auto b:digest) { hex+=chars[b>>4]; hex+=chars[b&15]; }
    if (len!=entry.size || _stricmp(hex.c_str(),entry.sha256)!=0) fail("Runtime digest differs from manifest");
}
void check_names(const Path& root, const Path& rel, std::set<Path>& seen_dirs,std::set<Path>& seen_files) {
    for (const auto& e:fs::directory_iterator(root/rel)) {
        Path name=e.path().filename(); safe_name(name.native());
        Path child=rel/name;
        const DWORD a=GetFileAttributesW(e.path().c_str());
        if (a==INVALID_FILE_ATTRIBUTES) winerr("Inspect runtime member");
        if (a&FILE_ATTRIBUTE_REPARSE_POINT) fail("Runtime contains a reparse point");
        if (a&FILE_ATTRIBUTE_DIRECTORY) {
            if (!layout().dirs.count(child) || !seen_dirs.insert(child).second) fail("Unexpected runtime directory");
        } else if (!layout().files.count(child) || !seen_files.insert(child).second) fail("Unexpected runtime file");
    }
}
std::vector<Handle> verify_tree(const Path& p,bool private_cache) {
    auto locks=hold_chain(p);
    auto hold_dir=[&](const Path& rel){
        auto lock=open_object(rel.empty()?p:p/rel,true,false,private_cache,private_cache);
        if (private_cache) security().check(lock.h,dir_acl(rel));
        locks.push_back(std::move(lock));
    };
    hold_dir({});
    for (const auto& dir:layout().dirs) hold_dir(dir);
    std::set<Path> dirs,files;
    check_names(p,{},dirs,files);
    for (const auto& dir:layout().dirs) check_names(p,dir,dirs,files);
    if (files.size()!=layout().files.size() || dirs.size()!=layout().dirs.size()) fail("Incomplete runtime tree");
    for (const auto& [rel,entry]:layout().files) {
        auto h=open_object(p/rel,false,true);
        if (private_cache && engine_member(rel)) security().check(h.h,engine_file_acl(rel));
        verify_bytes(h.h,*entry);
        locks.push_back(std::move(h));
    }
    return locks;
}
Path unique_stage(const Path& parent) {
    GUID g{};
    if (FAILED(CoCreateGuid(&g))) fail("Allocate temporary runtime name");
    wchar_t text[40]{};
    if (!StringFromGUID2(g,text,40)) fail("Format temporary runtime name");
    return make_dir(parent,Path(wstring(L"staging-")+text),true);
}
void cleanup_stage(const Path& p) noexcept {
    // Only names from our pinned manifest under this launch's newly created UUID directory.
    // Leave anything that no longer has the expected type or ownership untouched.
    try {
        auto parents=hold_chain(p.parent_path());
        auto top=open_object(p,true,false,true);
        security().set(p,AclKind::private_writable);
        for (const auto& dir:layout().dirs) {
            if (GetFileAttributesW((p/dir).c_str())==INVALID_FILE_ATTRIBUTES) continue;
            auto d=open_object(p/dir,true,false,true);
            security().set(p/dir,AclKind::private_writable);
            parents.push_back(std::move(d));
        }
        for (const auto& [rel,entry]:layout().files) DeleteFileW((p/rel).c_str());
    } catch (...) { return; }
    for (auto it=layout().dirs.rbegin();it!=layout().dirs.rend();++it) RemoveDirectoryW((p/ *it).c_str());
    RemoveDirectoryW(p.c_str());
}
void stage(const Path& src,const Path& cache,const Path& target) {
    auto source_dirs=hold_chain(src);
    for (const auto& rel:layout().dirs) source_dirs.push_back(open_object(src/rel,true));
    const Path tmp=unique_stage(cache);
    try {
        for (const auto& dir:layout().dirs) make_dir(tmp/dir.parent_path(),dir.filename(),true);
        for (const auto& [rel,entry]:layout().files) {
            auto input=open_object(src/rel,false,true);
            {
                Handle out(CreateFileW((tmp/rel).c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
                if (out.h==INVALID_HANDLE_VALUE) winerr("Create staged runtime file");
                verify_bytes(input.h,*entry,out.h);
                if (!FlushFileBuffers(out.h)) winerr("Flush staged runtime file");
            }
            if (engine_member(rel)) security().set(tmp/rel,engine_file_acl(rel));
        }
        for (auto it=layout().dirs.rbegin();it!=layout().dirs.rend();++it) security().set(tmp/ *it,dir_acl(*it));
        security().set(tmp,AclKind::private_sealed);
        if (MoveFileExW(tmp.c_str(),target.c_str(),MOVEFILE_WRITE_THROUGH)) return;
        const auto err=GetLastError();
        // A competing launcher can win publication. Its result is always reverified.
        if (GetFileAttributesW(target.c_str())==INVALID_FILE_ATTRIBUTES) winerr("Publish verified runtime",err);
    } catch (...) { cleanup_stage(tmp); throw; }
    cleanup_stage(tmp);
}
}

struct VerifiedRuntime::Locks { std::vector<Handle> paths; };
Path create_private_directory(const Path& parent,const Path& leaf) {
    auto locks=hold_chain(parent);
    return make_dir(parent,leaf);
}
Path user_root() {
    PWSTR location=nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&location))) fail("Locate Local AppData");
    std::unique_ptr<wchar_t,decltype(&CoTaskMemFree)> owned(location,&CoTaskMemFree);
    return create_private_directory(Path(location),L"Appa Chromium");
}
void verify_distribution(const Path& install_dir) { (void)verify_tree(install_dir/L"runtime",false); }
VerifiedRuntime::~VerifiedRuntime()=default;
VerifiedRuntime::VerifiedRuntime(const Path& install_dir,const Path& root) : locks_(std::make_unique<Locks>()) {
    auto held=hold_chain(root);
    auto private_root=open_object(root,true,false,true);
    security().check(private_root.h,AclKind::private_writable);
    const auto cache=make_dir(root,L"cache");
    auto cache_lock=open_object(cache,true,false,true);
    security().check(cache_lock.h,AclKind::private_writable);
    path=cache/(wstring(kRuntimeId)+L"-lpac1");
    if (GetFileAttributesW(path.c_str())==INVALID_FILE_ATTRIBUTES) {
        auto e=GetLastError();
        if (e!=ERROR_FILE_NOT_FOUND && e!=ERROR_PATH_NOT_FOUND) winerr("Locate runtime cache",e);
        (void)layout();
        stage(install_dir/L"runtime",cache,path);
    }
    locks_->paths=verify_tree(path,true);
}
