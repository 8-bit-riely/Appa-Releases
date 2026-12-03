// Sandboxed CEF guest for the Appa Linux X11 host. Only the two inherited
// anonymous pipes cross the trust boundary between the native host and UI.
#include "linux_window.h"
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <signal.h>
#include <cerrno>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <vector>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include "include/cef_app.h"
#include "include/cef_parser.h"

#include "include/cef_version.h"
#include "include/cef_version_info.h"
#include "trusted_views.h"

namespace {
using Dict = CefRefPtr<CefDictionaryValue>;
using Browser = CefRefPtr<CefBrowser>;
using Frame = CefRefPtr<CefFrame>;
using Request = CefRefPtr<CefRequest>;
namespace fs = std::filesystem;
using namespace std::chrono_literals;
constexpr int download_limit = 128 * 1024 * 1024;
std::atomic<bool> stopping{false};
std::mutex output_mutex;
int input_pipe=-1, output_pipe=-1;
std::string input_buffer;

class Task final : public CefTask {
 public:
  explicit Task(std::function<void()> f) : call_(std::move(f)) {}
  void Execute() override { call_(); }
 private:
  std::function<void()> call_;
  IMPLEMENT_REFCOUNTING(Task);
};
void post(CefThreadId thread, std::function<void()> f) {
  CefPostTask(thread, new Task(std::move(f)));
}
[[noreturn]] void fail() { _exit(71); }
Dict message(const char* type) {
  auto data = CefDictionaryValue::Create();
  data->SetString("type", type);
  return data;
}
void emit(Dict data) {
  auto value = CefValue::Create();
  value->SetDictionary(data);
  std::string line = CefWriteJSON(value, JSON_WRITER_DEFAULT).ToString() + "\n";
  std::lock_guard lock(output_mutex);
  if(line.size()>65536)fail();
  size_t at=0;
  while(at<line.size()){auto n=write(output_pipe,line.data()+at,line.size()-at);if(n<0&&errno==EINTR)continue;if(n<=0)fail();at+=n;}
}
Dict read_message() {
  for (;;) {
    auto line_end = input_buffer.find('\n');
    if (line_end != std::string::npos) {
      if (line_end > 65536) fail();
      auto value = CefParseJSON(input_buffer.substr(0, line_end), JSON_PARSER_RFC);
      input_buffer.erase(0, line_end + 1);
      if (!value || value->GetType() != VTYPE_DICTIONARY) fail();
      return value->GetDictionary();
    }
    if (stopping) return nullptr;
    pollfd fd{input_pipe,POLLIN,0};int r=poll(&fd,1,100);if(r<0&&errno==EINTR)continue;if(r<0)fail();if(!r)continue;
    char chunk[8192];ssize_t n=read(input_pipe,chunk,sizeof(chunk));if(n<0&&errno==EINTR)continue;if(n<=0)fail();
    input_buffer.append(chunk, n);
    if (input_buffer.size() > 65536 && input_buffer.find('\n') == std::string::npos) fail();
  }
}
bool https(const std::string& raw) {
  if (raw.size() > 8192 || !raw.starts_with("https://")) return false;
  CefURLParts parts;
  return CefParseURL(raw, parts) && CefString(&parts.scheme) == "https" &&
         !CefString(&parts.host).empty() && CefString(&parts.username).empty() && CefString(&parts.password).empty();
}
const char* type_name(cef_resource_type_t type) {
  switch (type) {
    case RT_MAIN_FRAME: case RT_NAVIGATION_PRELOAD_MAIN_FRAME: return "mainFrame";
    case RT_SUB_FRAME: case RT_NAVIGATION_PRELOAD_SUB_FRAME: return "subFrame";
    case RT_IMAGE: case RT_FAVICON: return "image";
    case RT_MEDIA: return "media";
    case RT_FONT_RESOURCE: return "font";
    case RT_STYLESHEET: return "stylesheet";
    case RT_SCRIPT: return "script";
    case RT_XHR: return "xhr";
    default: return "other";
  }
}
struct Config {
  HWND owner{};
  int proxy_port{}, api_port{};
  bool smoke=false;
  std::string proxy_password,session_token,csrf_token;
  fs::path profile, stage, assets;
};
std::function<void()> window_resize,window_close;
std::function<void(bool)> history_button;
Config startup(Dict data) {
  Config cfg;
  if (!data || data->GetString("type") != "init") fail();
  if(getppid()!=data->GetInt("parentPid"))fail();
  cfg.assets=fs::canonical("/proc/self/exe").parent_path().parent_path()/"ui";
  cfg.api_port=data->GetInt("apiPort");
  cfg.session_token=data->GetString("sessionToken").ToString();
  cfg.csrf_token=data->GetString("csrfToken").ToString();
  cfg.smoke=data->GetBool("smoke");
  if (cfg.api_port<=0 || cfg.api_port>65535 || cfg.api_port==data->GetInt("proxyPort")) fail();
  cfg.proxy_port = data->GetInt("proxyPort");
  cfg.proxy_password = data->GetString("proxyPassword").ToString();
  if (cfg.proxy_port <= 0 || cfg.proxy_port > 65535 || cfg.proxy_password.size() != 43 ||
      cfg.proxy_password.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != std::string::npos) fail();
  cfg.profile = data->GetString("profile").ToString();
  cfg.stage = data->GetString("stageDir").ToString();
  for (const auto& dir : {cfg.profile, cfg.stage}) {
    if (!dir.is_absolute() || dir.lexically_normal()!=dir ||
        !fs::is_directory(dir)) fail();
  }
  cfg.owner=linux_create();if(!cfg.owner)fail();
  return cfg;
}
struct Download {
  int id{};
  std::string url;
  fs::path stage;
  CefRefPtr<CefBeforeDownloadCallback> offer;
  CefRefPtr<CefDownloadItemCallback> transfer;
};

// Request callbacks belong to CEF's IO thread. IDs are unique across the
// session, and a decision must identify the same tab that issued the request.
struct PendingCheck {
  int tab;
  CefRefPtr<CefCallback> callback;
};
std::map<int,PendingCheck> checks;
int next_check=0;
void decide(int tab,int id,bool allow) {
  auto it=checks.find(id);
  if (it==checks.end() || it->second.tab!=tab) return;
  auto cb=it->second.callback;
  checks.erase(it);
  if (allow) cb->Continue(); else cb->Cancel();
}
void cancel_checks(int tab) {
  std::vector<CefRefPtr<CefCallback>> pending;
  for (auto it=checks.begin();it!=checks.end();) {
    if (it->second.tab!=tab) { ++it; continue; }
    pending.push_back(it->second.callback);
    it=checks.erase(it);
  }
  for (auto& cb:pending) cb->Cancel();
}

cef_return_value_t check_request(int tab,Request req,CefRefPtr<CefCallback> cb) {
  const auto url=req->GetURL().ToString();
  const auto resource=req->GetResourceType();
  if (url=="about:blank" && (resource==RT_MAIN_FRAME || resource==RT_SUB_FRAME)) return RV_CONTINUE;
  // Passive data resources never leave the process or reveal a URL.
  if (url.starts_with("data:") && url.size()<=1024*1024 &&
      (resource==RT_IMAGE || resource==RT_FONT_RESOURCE || resource==RT_MEDIA)) return RV_CONTINUE;
  if (url.size()>8192 || checks.size()>=128 || next_check>=INT_MAX-1) return RV_CANCEL;
  const int id=++next_check;
  checks.emplace(id,PendingCheck{tab,cb});
  auto item=message("request");
  item->SetInt("tab",tab);
  item->SetInt("id",id);
  item->SetString("url",url);
  item->SetString("resourceType",tab?type_name(resource):"other");
  emit(item);
  CefPostDelayedTask(TID_IO,new Task([tab,id] { decide(tab,id,false); }),35000);
  return RV_CONTINUE_ASYNC;
}

// CEF uses this fallback only when no page client handled a request. Workers
// shared across tabs still need policy checks without changing a tab's URL.
class SharedRequests final : public CefRequestContextHandler, public CefResourceRequestHandler {
 public:
  CefRefPtr<CefResourceRequestHandler> GetResourceRequestHandler(Browser,Frame,Request,bool,bool,
      const CefString&,bool&) override { return this; }
  cef_return_value_t OnBeforeResourceLoad(Browser,Frame,Request req,CefRefPtr<CefCallback> cb) override {
    return stopping?RV_CANCEL:check_request(0,req,cb);
  }
  void OnProtocolExecution(Browser,Frame,Request,bool& allow) override { allow=false; }
 private:
  IMPLEMENT_REFCOUNTING(SharedRequests);
};

// Count Unicode scalar values without splitting UTF-8 sequences.
size_t prefix_bytes(const std::string& text,size_t characters) {
  for (size_t i=0;i<text.size();++i) {
    if ((static_cast<unsigned char>(text[i])&0xc0)==0x80) continue;
    if (!characters) return i;
    --characters;
  }
  return text.size();
}

class Page final : public CefClient,
    public CefLifeSpanHandler, public CefRequestHandler, public CefResourceRequestHandler,
    public CefLoadHandler, public CefDisplayHandler, public CefContextMenuHandler,
    public CefPermissionHandler, public CefFocusHandler, public CefDownloadHandler, public CefKeyboardHandler,
    public CefJSDialogHandler, public CefDialogHandler, public CefDragHandler,
    public CefFindHandler {
 public:
  Page(int tab,const Config& config,int& transfer_tab,std::function<void(int)> closed)
      : tab_(tab),cfg_(config),transfer_tab_(transfer_tab),closed_(std::move(closed)) {}
  CefRefPtr<CefFindHandler> GetFindHandler() override { return this; }
  CefRefPtr<CefLifeSpanHandler> GetLifeSpanHandler() override { return this; }
  CefRefPtr<CefRequestHandler> GetRequestHandler() override { return this; }
  CefRefPtr<CefLoadHandler> GetLoadHandler() override { return this; }
  CefRefPtr<CefDisplayHandler> GetDisplayHandler() override { return this; }
  CefRefPtr<CefContextMenuHandler> GetContextMenuHandler() override { return this; }
  CefRefPtr<CefPermissionHandler> GetPermissionHandler() override { return this; }
  CefRefPtr<CefFocusHandler> GetFocusHandler() override { return this; }
  CefRefPtr<CefDownloadHandler> GetDownloadHandler() override { return this; }
  CefRefPtr<CefKeyboardHandler> GetKeyboardHandler() override { return this; }
  CefRefPtr<CefJSDialogHandler> GetJSDialogHandler() override { return this; }
  CefRefPtr<CefDialogHandler> GetDialogHandler() override { return this; }
  CefRefPtr<CefDragHandler> GetDragHandler() override { return this; }

  void create(CefRefPtr<CefRequestContext> context) {
    CefWindowInfo info;
    info.SetAsChild(cfg_.owner,CefRect(0,0,1,1));

    info.runtime_style = CEF_RUNTIME_STYLE_ALLOY;
    CefBrowserSettings prefs;
    prefs.javascript_close_windows = STATE_DISABLED;
    prefs.javascript_access_clipboard = STATE_DISABLED;
    prefs.javascript_dom_paste = STATE_DISABLED;
    if (!CefBrowserHost::CreateBrowser(info,this,"about:blank",prefs,nullptr,context)) fail();
  }
  Dict page_message(const char* type) const {
    auto data=message(type);
    data->SetInt("tab",tab_);
    return data;
  }
  bool closing() const { return closing_; }
  void OnAfterCreated(Browser browser) override {
    browser_=browser;
    if (closing_) {
      post(TID_UI,[self=CefRefPtr<Page>(this)] { self->destroy_child(); });
      return;
    }
    layout(bounds_,visible_,escape_);
  }
  void layout(CefRect bounds,bool visible,bool escape) {
    bounds_=bounds;
    visible_=visible && !closing_;
    escape_=escape;
    if (!browser_) return;
    const auto h=browser_->GetHost();
    if (!visible_) {
      linux_layout(h->GetWindowHandle(),0,0,1,1,false);
      return;
    }
    linux_layout(h->GetWindowHandle(),bounds.x,bounds.y,bounds.width,bounds.height,true);
    h->NotifyMoveOrResizeStarted();
  }
  void destroy_child() {
    // Alloy's default CloseBrowser posts WM_CLOSE to the top-level frame.
    // Destroy only this child so Chromium releases it through OnBeforeClose.
    if (browser_) browser_->GetHost()->CloseBrowser(true);
  }
  void close() {
    if (closing_.exchange(true)) return;
    visible_=false;
    pending_.clear();
    if (transfer_.id) {
      auto m=page_message("downloadDone");
      m->SetInt("id",transfer_.id); m->SetBool("ok",false);
      m->SetString("url",transfer_.url); m->SetInt("received",0);
      auto transfer=transfer_.transfer;
      transfer_={}; transfer_tab_=0;
      if (transfer) transfer->Cancel();
      emit(m);
    }
    post(TID_IO,[tab=tab_] { cancel_checks(tab); });
    destroy_child();
  }
  bool DoClose(Browser) override { return false; }
  void OnBeforeClose(Browser) override {
    browser_=nullptr;
    closed_(tab_);
  }
  bool OnSetFocus(Browser,FocusSource) override { return !visible_; }
  void open_tab(const CefString& target) {
    if (!visible_ || !https(target.ToString())) return;
    auto m=page_message("uiAction");
    m->SetString("action","open-tab");
    m->SetString("url",target);
    emit(m);
  }
  bool OnBeforePopup(Browser,Frame,int,const CefString& url,const CefString&,cef_window_open_disposition_t,bool gesture,
                     const CefPopupFeatures&,CefWindowInfo&,CefRefPtr<CefClient>&,CefBrowserSettings&,
                     Dict&,bool*) override {
    if (gesture) open_tab(url);
    return true;
  }
  bool OnOpenURLFromTab(Browser,Frame,const CefString& url,cef_window_open_disposition_t disposition,bool gesture) override {
    if (gesture && (disposition==CEF_WOD_NEW_FOREGROUND_TAB || disposition==CEF_WOD_NEW_BACKGROUND_TAB ||
                    disposition==CEF_WOD_NEW_WINDOW)) open_tab(url);
    return true;
  }
  bool OnBeforeBrowse(Browser,Frame f,Request r,bool gesture,bool redirect) override {
    const auto url=r->GetURL().ToString();
    if (nav_ && f->IsMain() && (url==nav_url_ || (redirect && !nav_expected_.empty()))) nav_expected_=url;
    return url!="about:blank" && !https(url);
  }
  CefRefPtr<CefResourceRequestHandler> GetResourceRequestHandler(Browser,Frame,Request,bool,bool,
      const CefString&,bool&) override { return this; }
  cef_return_value_t OnBeforeResourceLoad(Browser,Frame,Request req,CefRefPtr<CefCallback> cb) override {
    return closing_?RV_CANCEL:check_request(tab_,req,cb);
  }
  void OnProtocolExecution(Browser,Frame,Request,bool& allow) override { allow=false; }
  bool GetAuthCredentials(Browser,const CefString&,bool proxy,const CefString& host,int port,
      const CefString& realm,const CefString& scheme,CefRefPtr<CefAuthCallback> cb) override {
    auto name=scheme.ToString();
    std::transform(name.begin(),name.end(),name.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
    if (proxy && host=="127.0.0.1" && port==cfg_.proxy_port &&
        realm=="Appa local browser" && name=="basic") {
      cb->Continue("appa",cfg_.proxy_password); return true;
    }
    return false;
  }
  bool OnSelectClientCertificate(Browser,bool,const CefString&,int,const X509CertificateList&,
      CefRefPtr<CefSelectClientCertificateCallback> cb) override { cb->Select(nullptr); return true; }
  bool OnCertificateError(Browser,ErrorCode,const CefString&,CefRefPtr<CefSSLInfo>,
                          CefRefPtr<CefCallback> cb) override {
    cb->Cancel();
    return true;
  }
  void OnRenderProcessTerminated(Browser,TerminationStatus,int,const CefString&) override { if (!stopping) fail(); }
  using Context=CefRefPtr<CefContextMenuParams>;
  static constexpr int open_link=MENU_ID_USER_FIRST;
  static constexpr int save_passage=MENU_ID_USER_FIRST+1;
  bool passage_source(Frame frame,Context params) const {
    if (!visible_ || !frame || !frame->IsMain() || params->IsEditable() ||
        !(params->GetEditStateFlags()&CM_EDITFLAG_CAN_COPY) || params->GetSelectionText().empty()) return false;
    const auto url=frame->GetURL();
    return url==params->GetPageUrl() && url==browser_->GetMainFrame()->GetURL() &&
           https(url.ToString()) && url.length()<=3000;
  }
  bool passage_fits(Context params) const {
    const auto text=params->GetSelectionText().ToString();
    if (prefix_bytes(text,8000)<text.size()) return false;
    return std::none_of(text.begin(),text.end(),[](unsigned char c) {
      return c<32 && c!='\n' && c!='\r' && c!='\t';
    });
  }
  void OnBeforeContextMenu(Browser,Frame frame,Context params,CefRefPtr<CefMenuModel> menu) override {
    menu->Clear();
    if (!visible_) return;
    if (https(params->GetLinkUrl().ToString())) menu->AddItem(open_link,"Open link in new tab");
    if (params->GetEditStateFlags()&CM_EDITFLAG_CAN_COPY) menu->AddItem(MENU_ID_COPY,"Copy");
    if (params->GetEditStateFlags()&CM_EDITFLAG_CAN_SELECT_ALL) menu->AddItem(MENU_ID_SELECT_ALL,"Select all");
    if (passage_source(frame,params)) {
      const bool fits=passage_fits(params);
      menu->AddItem(save_passage,fits?"Save passage":"Select up to 8,000 characters of text");
      menu->SetEnabled(save_passage,fits);
    }
  }
  bool OnContextMenuCommand(Browser,Frame frame,Context params,int command,EventFlags) override {
    if (!visible_) return true;
    if (command==open_link) open_tab(params->GetLinkUrl());
    else if (command==save_passage && passage_source(frame,params) && passage_fits(params)) {
      auto m=page_message("uiAction");
      m->SetString("action","save-passage");
      m->SetString("url",frame->GetURL());
      m->SetString("text",params->GetSelectionText());
      emit(m);
    }
    return command!=MENU_ID_COPY && command!=MENU_ID_SELECT_ALL;
  }
  bool OnDragEnter(Browser,CefRefPtr<CefDragData>,DragOperationsMask) override { return true; }
  bool OnRequestMediaAccessPermission(Browser,Frame,const CefString&,uint32_t,CefRefPtr<CefMediaAccessCallback> cb) override {
    cb->Cancel(); return true;
  }
  bool OnShowPermissionPrompt(Browser,uint64_t,const CefString&,uint32_t,CefRefPtr<CefPermissionPromptCallback> cb) override {
    cb->Continue(CEF_PERMISSION_RESULT_DENY); return true;
  }
  bool OnJSDialog(Browser,const CefString&,JSDialogType,const CefString&,const CefString&,
      CefRefPtr<CefJSDialogCallback>,bool& suppress) override { suppress=true; return false; }
  bool OnBeforeUnloadDialog(Browser,const CefString&,bool,CefRefPtr<CefJSDialogCallback> cb) override {
    cb->Continue(true,""); return true;
  }
  bool OnFileDialog(Browser,FileDialogMode mode,const CefString&,const CefString&,
      const std::vector<CefString>&,const std::vector<CefString>&,const std::vector<CefString>&,
      CefRefPtr<CefFileDialogCallback> cb) override {
    // Chromium performs the web user-activation check before asking for a picker.
    if (foreground() && (mode==FILE_DIALOG_OPEN || mode==FILE_DIALOG_OPEN_MULTIPLE ||
                         mode==FILE_DIALOG_OPEN_FOLDER)) return false;
    cb->Cancel();
    return true;
  }
  void OnGotFocus(Browser) override { if (ready_ && visible_) emit(page_message("focus")); }
  void ui_action(const char* action) {
    if (!visible_) return;
    auto m=page_message("uiAction");
    m->SetString("action",action);
    emit(m);
  }
  bool OnPreKeyEvent(Browser,const CefKeyEvent& key,CefEventHandle,bool*) override {
    if (!visible_ || key.type!=KEYEVENT_RAWKEYDOWN) return false;
    const int vk=key.windows_key_code;
    const char* action=appa_ui::Shortcut(key,true);
    if (vk==VK_ESCAPE && escape_) action="escape";
    if (!action) return false;
    if (!(key.modifiers&EVENTFLAG_IS_REPEAT)) ui_action(action);
    return true;
  }
  void zoom_result() {
    auto m=page_message("zoomResult");
    m->SetInt("zoom",static_cast<int>(std::lround(100*std::pow(1.2,browser_->GetHost()->GetZoomLevel()))));
    emit(m);
  }
  void OnFindResult(Browser,int,int count,const CefRect&,int active,bool final) override {
    if (!finding_) return;
    auto m=page_message("findResult");
    m->SetInt("count",count);
    m->SetInt("active",active);
    m->SetBool("final",final);
    emit(m);
  }
  void state(const CefString& address = CefString()) {
    if (!browser_ || !ready_ || closing_) return;
    auto m=page_message("state");
    m->SetString("url",address.empty()?browser_->GetMainFrame()->GetURL():address); m->SetString("title",title_);
    m->SetBool("loading",browser_->IsLoading()); m->SetBool("back",browser_->CanGoBack());
    m->SetBool("forward",browser_->CanGoForward()); emit(m);
  }
  void OnAddressChange(Browser,Frame f,const CefString& address) override { if (f->IsMain()) state(address); }
  void OnTitleChange(Browser,const CefString& title) override {
    title_=title.ToString();
    title_.resize(prefix_bytes(title_,120));
    state();
  }
  void OnLoadingStateChange(Browser,bool,bool,bool) override { state(); }
  void finished(bool ok,const CefString& url,int error=0) {
    if (!nav_) return;
    auto m=page_message("finished"); m->SetInt("id",nav_); m->SetString("url",url); m->SetBool("ok",ok);
    m->SetInt("netError",error);
    nav_=0; nav_expected_.clear(); emit(m);
  }
  void OnLoadEnd(Browser,Frame f,int status) override {
    if (!f->IsMain() || closing_) return;
    if (!ready_ && f->GetURL()=="about:blank") {
      ready_=true;
      if (tab_==1) {
        auto m=message("ready");
        m->SetString("version",std::to_string(CHROME_VERSION_MAJOR)+"."+std::to_string(CHROME_VERSION_MINOR)+"."+
                 std::to_string(CHROME_VERSION_BUILD)+"."+std::to_string(CHROME_VERSION_PATCH));
        emit(m);
      }
      auto pending=std::move(pending_);
      for (const auto& d:pending) command(d);
      return;
    }
    if (https(f->GetURL().ToString())) {
      auto committed=page_message("loaded");
      committed->SetString("url",f->GetURL());
      committed->SetInt("status",status);
      emit(committed);
      zoom_result();
    }
    // A site's 404 or maintenance page is still a committed document.
    // OnLoadError reports certificate, connection and policy failures separately.
    if (nav_ && nav_started_ && f->GetURL()==nav_expected_) finished(status>0,f->GetURL());
  }
  void OnLoadStart(Browser,Frame f,TransitionType) override {
    if (f->IsMain()) title_.clear();
    if (f->IsMain() && nav_ && f->GetURL()==nav_expected_) nav_started_=true;
  }
  void OnLoadError(Browser,Frame f,ErrorCode code,const CefString&,const CefString& url) override {
    if (f->IsMain() && ready_) {
      auto error=page_message("failure");
      error->SetString("url",url); error->SetInt("code",code); emit(error);
    }
    if (f->IsMain() && (url==nav_url_ || url==nav_expected_)) finished(false,url,code);
  }
  bool foreground() const { return browser_ && visible_ && linux_focused(cfg_.owner); }
  bool CanDownload(Browser,const CefString& url,const CefString& method) override {
    if (!foreground() || transfer_tab_ || (method!="GET" && method!="POST") || !https(url.ToString())) return false;
    gesture_url_=url.ToString(); gesture_time_=std::chrono::steady_clock::now(); return true;
  }
  bool OnBeforeDownload(Browser,CefRefPtr<CefDownloadItem> item,const CefString& name,
                        CefRefPtr<CefBeforeDownloadCallback> cb) override {
    const auto url=item->GetURL().ToString(), original=item->GetOriginalUrl().ToString();
    const bool allowed=foreground() && !transfer_tab_ && (url==gesture_url_ || original==gesture_url_) &&
                       std::chrono::steady_clock::now()-gesture_time_<10s && https(url) && https(original) &&
                       item->GetId()>0 && item->GetId()<=INT_MAX && item->GetTotalBytes()<=download_limit;
    gesture_url_.clear();
    if (!allowed) return true;  // Dropping the offered callback cancels the file.
    transfer_tab_=tab_;
    transfer_.id=static_cast<int>(item->GetId()); transfer_.url=url; transfer_.offer=cb;
    auto m=page_message("download"); m->SetInt("id",transfer_.id); m->SetString("url",url);
    m->SetString("originalUrl",original); m->SetString("name",name.ToString().substr(0,1024));
    m->SetDouble("total",static_cast<double>(item->GetTotalBytes())); m->SetBool("gesture",true); emit(m);
    return true;
  }
  void OnDownloadUpdated(Browser,CefRefPtr<CefDownloadItem> item,CefRefPtr<CefDownloadItemCallback> cb) override {
    if (item->GetId()!=static_cast<unsigned>(transfer_.id) || !transfer_.id) return;
    transfer_.transfer=cb;
    const auto bytes=item->GetReceivedBytes();
    if (bytes>download_limit || (!transfer_.stage.empty() && !item->GetFullPath().empty() &&
        fs::path(item->GetFullPath().ToString()).parent_path()!=cfg_.stage)) { cb->Cancel(); return; }
    if (item->IsComplete() || item->IsCanceled() || item->IsInterrupted()) {
      auto m=page_message("downloadDone"); m->SetInt("id",transfer_.id);
      m->SetBool("ok",item->IsComplete() && !transfer_.stage.empty() &&
          fs::path(item->GetFullPath().ToString())==transfer_.stage &&
          transfer_.url==item->GetURL().ToString() && bytes>=0 && bytes<=download_limit);
      m->SetDouble("received",static_cast<double>(bytes)); m->SetString("url",item->GetURL());
      transfer_={}; transfer_tab_=0; emit(m);
    } else {
      auto m=page_message("progress"); m->SetInt("id",transfer_.id);
      m->SetDouble("received",static_cast<double>(bytes)); emit(m);
    }
  }
  void command(Dict d) {
    if (closing_) return;
    if (!ready_) {
      if (pending_.size()>=256) fail();
      pending_.push_back(d);
      return;
    }
    const auto type=d->GetString("type").ToString();
    auto b=browser_;
    auto h=b->GetHost();
    const int id=d->GetInt("id");
    if (type=="find") {
      const auto text=d->GetString("text");
      finding_=!text.empty();
      if (finding_) h->Find(text,d->GetBool("forward"),false,d->GetBool("next"));
      else h->StopFinding(true);
    } else if (type=="stopFind") {
      finding_=false;
      h->StopFinding(true);
    } else if (type=="zoom") {
      const int delta=d->GetInt("delta");
      h->Zoom(delta>0?CEF_ZOOM_COMMAND_IN:delta<0?CEF_ZOOM_COMMAND_OUT:CEF_ZOOM_COMMAND_RESET);
      zoom_result();
    } else if (type=="layout") {
      const int x=d->GetInt("x"), y=d->GetInt("y"), w=d->GetInt("width"), height=d->GetInt("height");
      if (x<0 || y<0 || w<0 || height<0 || w>32768 || height>32768) fail();
      visible_=d->GetBool("visible");
      auto handle=h->GetWindowHandle();
      linux_layout(handle,x,y,w,height,visible_);
    } else if (type=="navigate") {
      auto url=d->GetString("url").ToString();
      if (id<=0 || (url!="about:blank" && !https(url))) fail();
      finished(false,b->GetMainFrame()->GetURL());
      nav_=id; nav_url_=url; nav_expected_=url; nav_started_=false;
      if (url=="about:blank" && b->GetMainFrame()->GetURL()=="about:blank" && !b->IsLoading()) {
        finished(true,url); return;
      }
      b->GetMainFrame()->LoadURL(url);
    } else if (type=="action") {
      auto a=d->GetString("name").ToString();
      if (a=="discard") {
        visible_=false; linux_layout(h->GetWindowHandle(),0,0,1,1,false); h->SetAudioMuted(true);
        b->StopLoad(); b->GetMainFrame()->LoadURL("about:blank");
      } else if (a=="back") b->GoBack();
      else if (a=="forward") b->GoForward();
      else if (a=="reload") b->Reload();
      else if (a=="stop") b->StopLoad();
      else if (a=="focus") h->SetFocus(true);
      else if (a=="mute" || a=="unmute") h->SetAudioMuted(a=="mute");
      else fail();
    } else if (type=="cancel" || type=="save") {
      if (!id || id!=transfer_.id) return;
      auto p=d->GetString("path").ToString();
      if (type=="cancel" || p.empty()) {
        if (transfer_.transfer) transfer_.transfer->Cancel();
        if (transfer_.stage.empty()) { transfer_={}; transfer_tab_=0; }
        return;
      }
      const fs::path dest=p;
      if (!transfer_.offer || dest.parent_path()!=cfg_.stage || dest.lexically_normal()!=dest ||
          !dest.filename().string().starts_with("download-") || dest.filename().string().find(':')!=std::string::npos ||
          true /* No Linux website-download publication in this build */) fail();
      transfer_.stage=dest;
      auto cb=transfer_.offer; transfer_.offer=nullptr; cb->Continue(p,false);
    } else fail();
  }
 private:
  const int tab_;
  const Config& cfg_;
  int& transfer_tab_;
  std::function<void(int)> closed_;
  std::atomic<bool> closing_{false};
  std::vector<Dict> pending_;
  CefRect bounds_{0,0,1,1};
  bool escape_=false,finding_=false;
  Browser browser_; // UI thread
  bool visible_=false, nav_started_=false,ready_=false;
  int nav_=0;
  std::string nav_url_,nav_expected_,title_,gesture_url_;
  std::chrono::steady_clock::time_point gesture_time_;
  Download transfer_;
  IMPLEMENT_REFCOUNTING(Page);
};

class Guest final : public CefApp, public CefBrowserProcessHandler {
 public:
  explicit Guest(Config c) : cfg_(std::move(c)) {}
  CefRefPtr<CefBrowserProcessHandler> GetBrowserProcessHandler() override { return this; }
  void OnBeforeCommandLineProcessing(const CefString& type, CefRefPtr<CefCommandLine> line) override {
    if (!type.empty()) return;
    for (auto flag : {"site-per-process","disable-quic","disable-sync","disable-background-networking",
                      "disable-component-update","disable-domain-reliability","dns-prefetch-disable",
                      "disable-extensions","disable-print-preview","disable-printing",
                      "disable-chrome-login-prompt"}) line->AppendSwitch(flag);
    line->AppendSwitchWithValue("proxy-server","http://127.0.0.1:"+std::to_string(cfg_.proxy_port));
    line->AppendSwitchWithValue("proxy-bypass-list","<-loopback>");
    line->AppendSwitchWithValue("host-resolver-rules","MAP * ~NOTFOUND, EXCLUDE 127.0.0.1");
    line->AppendSwitchWithValue("force-webrtc-ip-handling-policy","disable_non_proxied_udp");
    line->AppendSwitchWithValue("auth-schemes","basic");
    auto features=line->GetSwitchValue("enable-features").ToString();
    if (!features.empty()) features+=",";
    line->AppendSwitchWithValue("enable-features",features+"NetworkServiceSandbox");
  }
  void OnContextInitialized() override {
    CefPostDelayedTask(TID_UI,new Task([this]{poll_window();}),16);
    window_resize=[this] { layout(); };
    window_close=[this] { close_all(); };
    history_button=[this](bool forward) {
      auto it=pages_.find(selected_);
      if (it!=pages_.end()) it->second->ui_action(forward?"forward":"back");
    };
    auto window=message("window");
    window->SetString("window",std::to_string(cfg_.owner)); emit(window);
    appa_ui::TrustedConfig trusted_config{cfg_.owner,cfg_.assets,cfg_.profile/"Research",cfg_.api_port,
      cfg_.session_token,cfg_.csrf_token,[this](Dict event) {
        if (event->GetString("type")=="trustedClosed") {
          trusted_closed_=true; finish_close(); return;
        }
        if (event->GetString("type")=="trustedFailure") fail();
        if (event->GetString("type")=="painted") {
          if (transition_ && event->GetInt("transitionId")==transition_) {
            transition_=0;
            layout();
          }
          return;
        }
        emit(event);
      },cfg_.smoke};
    trusted_=std::make_unique<appa_ui::TrustedViews>(std::move(trusted_config));
    trusted_->Create();
    CefRequestContextSettings settings;
    CefString(&settings.cache_path)=(cfg_.profile/"Browser").string();
    context_=CefRequestContext::CreateContext(settings,new SharedRequests());
    create_tab(1);
  }
  void poll_window(){if(stopping)return;linux_poll(cfg_.owner,window_resize,window_close);if(!stopping)CefPostDelayedTask(TID_UI,new Task([this]{poll_window();}),16);}
  void create_tab(int tab) {
    if (tab<=0 || pages_.contains(tab)) fail();
    const auto live=std::count_if(pages_.begin(),pages_.end(),[](const auto& entry) {
      return !entry.second->closing();
    });
    if (live>=24) fail();
    auto page=CefRefPtr<Page>(new Page(tab,cfg_,transfer_tab_,[this](int closed) {
      // CEF can synchronously notify closure inside DestroyWindow. Release the
      // final client reference after returning from the callback.
      post(TID_UI,[self=CefRefPtr<Guest>(this),closed] {
        self->pages_.erase(closed);
        self->finish_close();
      });
    }));
    pages_.emplace(tab,page);
    page->create(context_);
  }
  void close_all() {
    if (closing_) return;
    closing_=true;
    emit(message("closing"));
    post(TID_IO,[] { cancel_checks(0); });
    if (trusted_) trusted_->Close();
    for (auto& [id,page]:pages_) page->close();

  }
  void finish_close() {
    if (closing_ && pages_.empty() && trusted_closed_) {
      stopping=true;
      window_close={}; window_resize={}; history_button={};
      linux_destroy(cfg_.owner);
      CefQuitMessageLoop();
    }
  }
  void restore_window(){linux_full(cfg_.owner,false);expanded_=false;}
  void expand(bool requested) {
    expanded_=requested&&!research_visible_;linux_full(cfg_.owner,expanded_);
    layout();
    auto result=message("expanded");
    result->SetBool("expanded",expanded_);
    emit(result);
  }
  void layout() {
    if (closing_ || !trusted_) return;
    int width=1,height=1;linux_size(cfg_.owner,width,height);
    const int top=std::min(height,bar_height_);
    const CefRect content(0,top,width,(std::max)(1,height-top));
    for (auto& [id,page]:pages_) {
      if (id!=selected_) page->layout(content,false,false);
    }
    trusted_->Layout(CefRect(0,0,width,(visible_ || research_visible_)?top:height),content,research_visible_);
    auto it=pages_.find(selected_);
    if (it!=pages_.end()) it->second->layout(content,visible_ && !transition_,expanded_ || escape_);
  }
  void command(Dict d) {
    if (closing_ || stopping) return;
    const auto type=d->GetString("type").ToString();
    const int tab=d->HasKey("tab")?d->GetInt("tab"):1;
    if (type=="createTab") {
      create_tab(tab);
    } else if (type=="closeTab") {
      auto it=pages_.find(tab);
      if (it!=pages_.end()) it->second->close();
    } else if (type=="panes") {
      // Do not expose another page under the previous address. The toolbar
      // acknowledges the newly painted selection through its private origin.
      if (tab!=selected_) {
        selected_=tab;
        if (next_transition_==INT_MAX) next_transition_=0;
        transition_=++next_transition_;
      }
      escape_=d->GetBool("escape");
      visible_=d->GetBool("web"); research_visible_=d->GetBool("research");
      if (visible_ && research_visible_) fail();
      bar_height_=d->HasKey("barHeight")?d->GetInt("barHeight"):78;
      if (bar_height_<40 || bar_height_>512) fail();
      if (research_visible_ && expanded_) expand(false);
      else layout();
    } else if (type=="expand") {
      expand(d->GetBool("expanded"));
    } else if (type=="toolbarState") {
      auto state=d->GetDictionary("state");
      if (!state) return;
      if (transition_ && state->GetInt("tab")==selected_) state->SetInt("transitionId",transition_);
      trusted_->ToolbarState(state);
    } else if (type=="focusFind") {
      trusted_->FindFocus();
    } else if (type=="savePassage") {
      trusted_->SavePassage(d);
    } else if (type=="exploreSearch") {
      trusted_->ExploreSearch(d->GetString("query").ToString());
    } else if (type=="showSaved") {
      trusted_->ShowSaved(d->GetString("query").ToString());
    } else if (type=="addressFocus") {
      trusted_->AddressFocus();
    } else if (type=="show") {
      
    } else if (type=="action" && d->GetString("name")=="close") {
      close_all();
    } else {
      auto it=pages_.find(tab);
      if (it!=pages_.end()) it->second->command(d);
    }
  }
 private:
  const Config cfg_;
  std::unique_ptr<appa_ui::TrustedViews> trusted_;
  CefRefPtr<CefRequestContext> context_;
  std::map<int,CefRefPtr<Page>> pages_;
  int selected_=1,transfer_tab_=0;
  int next_transition_=0,transition_=0;
  bool visible_=false,research_visible_=true, trusted_closed_=false, closing_=false;
  bool expanded_=false,escape_=false;

  int bar_height_=78;
  IMPLEMENT_REFCOUNTING(Guest);
};
}

int main(int argc,char** argv) {
  CefMainArgs args(argc,argv);
  int child=CefExecuteProcess(args,nullptr,nullptr);if(child>=0)return child;
  if(argc!=1||geteuid()==0)return 66;
  int parent=getppid();if(prctl(PR_SET_PDEATHSIG,SIGTERM)<0||parent!=getppid()||parent<=1)return 65;
  struct stat si{},so{};if(fstat(0,&si)||fstat(1,&so)||!S_ISFIFO(si.st_mode)||!S_ISFIFO(so.st_mode))return 64;
  input_pipe=fcntl(0,F_DUPFD_CLOEXEC,64);output_pipe=fcntl(1,F_DUPFD_CLOEXEC,64);
  int nullfd=open("/dev/null",O_RDWR|O_CLOEXEC);
  if(input_pipe<0||output_pipe<0||nullfd<0||dup2(nullfd,0)<0||dup2(nullfd,1)<0)return 64;close(nullfd);
  cef_version_info_t info{}; info.size=sizeof(info); cef_version_info_all(&info);
  if (info.chrome_version_major!=CHROME_VERSION_MAJOR || info.chrome_version_minor!=CHROME_VERSION_MINOR ||
      info.chrome_version_build!=CHROME_VERSION_BUILD || info.chrome_version_patch!=CHROME_VERSION_PATCH) return 65;
  const auto config=startup(read_message());
  CefSettings settings;
  settings.command_line_args_disabled=true;
  settings.no_sandbox=false;
  settings.log_severity=LOGSEVERITY_DISABLE;
  CefString(&settings.root_cache_path)=config.profile.string();
  CefString(&settings.cache_path)=(config.profile / "Browser").string();
  auto app=CefRefPtr<Guest>(new Guest(config));
  if (!CefInitialize(args,settings,app,nullptr)) return 67;
  std::thread input([app] {
    while (!stopping) {
      auto d=read_message(); if (!d) break;
      if (d->GetString("type")=="decision") {
        const int id=d->GetInt("id");
        const bool allow=d->GetType("allow")==VTYPE_BOOL && d->GetBool("allow");
        const int tab=d->HasKey("tab")?d->GetInt("tab"):1;
        post(TID_IO,[tab,id,allow] { decide(tab,id,allow); });
      } else post(TID_UI,[app,d] { app->command(d); });
    }
  });
  CefRunMessageLoop();
  stopping=true; input.join(); app=nullptr; CefShutdown();
  return 0;
}
