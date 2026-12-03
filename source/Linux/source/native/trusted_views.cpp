#include "trusted_views.h"
#include <curl/curl.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <stdexcept>
#include <vector>
#include "include/cef_client.h"
#include "include/cef_parser.h"
#include "include/cef_request_context.h"
#include "include/cef_request_context_handler.h"
#include "include/cef_resource_handler.h"
#include "include/cef_task.h"

namespace appa_ui {
namespace {
using Dict = CefRefPtr<CefDictionaryValue>;
using Browser = CefRefPtr<CefBrowser>;
using Frame = CefRefPtr<CefFrame>;
using Request = CefRefPtr<CefRequest>;
using Callback = CefRefPtr<CefCallback>;
namespace fs = std::filesystem;
const std::string toolbar = "https://toolbar.appa.invalid";
const std::string research = "https://research.appa.invalid";
const char* toolbar_csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
const char* research_csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types appa-library-import";
const char* worker_csp = "default-src 'none'; script-src https://research.appa.invalid/library.js; connect-src 'none'; worker-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
const std::set<std::string> get_routes = {"/api/status","/api/session","/api/connectors","/api/grants"};
const std::set<std::string> post_routes = {"/api/discover","/api/answer","/api/read","/api/cancel"};
const std::set<std::string> actions = {"go","web","research","back","forward","reload","copy-file",
    "expand","escape","bookmarks","dismiss-bookmarks","new-tab","close-tab","select-tab",
    "reopen-tab","next-tab","previous-tab","find","find-next","find-previous","stop-find",
    "zoom-in","zoom-out","zoom-reset","show-saved","explore-search","tools","dismiss-tools"};
constexpr size_t input_limit = 128u * 1024u, output_limit = 8u * 1024u * 1024u;
struct Reply { int status=403; std::string mime="application/json", body="{\"error\":\"Appa could not complete this local request.\"}"; };
struct Asset { std::string name,mime,bytes; };
struct Shared {
    TrustedConfig cfg;
    std::map<std::string,Asset> assets;
    std::atomic<int> active_api{0};
    std::atomic<bool> closing{false};
    bool toolbar_ready=false,research_ready=false,session_ok=false,status_ok=false,announced=false;
    int toolbar_id=0,research_id=0; // UI thread only. Avoid retaining the browsers through their clients.
    int closed=0;
    explicit Shared(TrustedConfig c):cfg(std::move(c)) {}
};

Dict event(const char* type) { auto d=CefDictionaryValue::Create();d->SetString("type",type);return d; }
void maybe_ready(const std::shared_ptr<Shared>& s) {
    if(s->toolbar_ready&&s->research_ready&&s->session_ok&&s->status_ok&&!s->announced&&!s->closing){
        s->announced=true;s->cfg.emit(event("trustedReady"));
    }
}
class Task final: public CefTask {
public:
    explicit Task(std::function<void()> f):fn(std::move(f)){}
    void Execute() override { fn(); }
private:
    std::function<void()> fn;
    IMPLEMENT_REFCOUNTING(Task);
};
bool post(CefThreadId id,std::function<void()> f) {return CefPostTask(id,new Task(std::move(f)));}
Reply local_api(const TrustedConfig& c,const std::string& method,const std::string& endpoint,const std::string& body){
    Reply fail;fail.status=502;
    if(!get_routes.contains(endpoint)&&!post_routes.contains(endpoint))return fail;
    std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> h(curl_easy_init(),curl_easy_cleanup);
    if(!h)return fail;
    std::string dest="http://127.0.0.1:"+std::to_string(c.api_port)+endpoint;
    std::string cookie="Cookie: appa_session="+c.session_token,csrf="X-Appa-CSRF: "+c.csrf_token;
    curl_slist* raw=nullptr;
    for(const std::string& v:std::vector<std::string>{"Accept: application/json","Content-Type: application/json",cookie,csrf}){
        auto next=curl_slist_append(raw,v.c_str()); if(!next){curl_slist_free_all(raw);return fail;} raw=next;
    }
    std::unique_ptr<curl_slist,decltype(&curl_slist_free_all)> headers(raw,curl_slist_free_all);
    Reply out;out.body.clear();
    auto write=+[](char* p,size_t a,size_t b,void* user)->size_t{
        auto& s=*static_cast<std::string*>(user);size_t n=a*b;if(n>output_limit-s.size())return 0;
        s.append(p,n);return n;
    };
    curl_easy_setopt(h.get(),CURLOPT_URL,dest.c_str());curl_easy_setopt(h.get(),CURLOPT_PROXY,"");
    curl_easy_setopt(h.get(),CURLOPT_NOSIGNAL,1L);curl_easy_setopt(h.get(),CURLOPT_CONNECTTIMEOUT,3L);
    curl_easy_setopt(h.get(),CURLOPT_TIMEOUT,90L);curl_easy_setopt(h.get(),CURLOPT_FOLLOWLOCATION,0L);
    curl_easy_setopt(h.get(),CURLOPT_HTTPHEADER,raw);curl_easy_setopt(h.get(),CURLOPT_WRITEFUNCTION,write);
    curl_easy_setopt(h.get(),CURLOPT_WRITEDATA,&out.body);
    if(method=="POST"){curl_easy_setopt(h.get(),CURLOPT_POSTFIELDS,body.c_str());curl_easy_setopt(h.get(),CURLOPT_POSTFIELDSIZE,static_cast<long>(body.size()));}
    else if(method!="GET")return fail;
    if(curl_easy_perform(h.get())!=CURLE_OK)return fail;
    long status=0;curl_easy_getinfo(h.get(),CURLINFO_RESPONSE_CODE,&status);
    if(status<200||status>599||(status>=300&&status<400))return fail;
    out.status=static_cast<int>(status);return out;
}


bool body_bytes(Request request,std::string& data,size_t limit) {
    auto post_data=request->GetPostData();
    if(!post_data)return true;
    CefPostData::ElementVector items;post_data->GetElements(items);
    if(post_data->HasExcludedElements()||items.size()>16)return false;
    for(auto& item:items) {
        if(item->GetType()!=PDE_TYPE_BYTES)return false;
        const size_t n=item->GetBytesCount();
        if(n>limit-data.size())return false;
        const auto offset=data.size();data.resize(offset+n);
        if(n&&item->GetBytes(n,data.data()+offset)!=n)return false;
    }
    return true;
}
std::string json_text(Dict d) {
    auto value=CefValue::Create();value->SetDictionary(d);return CefWriteJSON(value,JSON_WRITER_DEFAULT).ToString();
}
bool acceptable_link(const std::string& u) {
    if(!u.starts_with("https://")||u.size()>8192)return false;
    CefURLParts parts{};
    if(!CefParseURL(u,parts))return false;
    std::string host=CefString(&parts.host).ToString();
    return !host.empty()&&host!="research.appa.invalid"&&host!="toolbar.appa.invalid"&&
           !parts.username.length&&!parts.password.length;
}
bool is_page(const std::string& url,const std::string& origin) {
    return url==origin+"/"||url.starts_with(origin+"/#");
}
void run_script(Browser browser,const std::string& origin,const std::string& js) {
    if(!browser)return;
    auto frame=browser->GetMainFrame();
    if(frame&&frame->IsValid()&&is_page(frame->GetURL().ToString(),origin))
        frame->ExecuteJavaScript(js,origin+"/",1);
}
bool nonnegative(Dict d,const char* field) {
    return d->GetType(field)==VTYPE_INT&&d->GetInt(field)>=0;
}
bool bookmark_message(Dict d,bool request) {
    if(!nonnegative(d,"requestId")||!nonnegative(d,"offset"))return false;
    if(request){
        if(d->GetSize()!=(d->HasKey("query")?5u:4u)||d->GetType("action")!=VTYPE_STRING||d->GetType("url")!=VTYPE_STRING)return false;
        const auto action=d->GetString("action").ToString();
        const auto url=d->GetString("url").ToString();
        if(action!="list"&&action!="save"&&action!="remove")return false;
        if(d->HasKey("query")&&(action!="list"||d->GetType("query")!=VTYPE_STRING||d->GetString("query").length()>300))return false;
        return (action=="list"&&url.empty())||acceptable_link(url);
    }
    if(d->GetSize()!=6||d->GetType("saved")!=VTYPE_BOOL||!nonnegative(d,"total")||
       d->GetType("error")!=VTYPE_STRING||d->GetString("error").length()>1024||
       d->GetType("items")!=VTYPE_LIST)return false;
    auto items=d->GetList("items");
    if(items->GetSize()>12)return false;
    for(size_t i=0;i<items->GetSize();++i){
        if(items->GetType(i)!=VTYPE_DICTIONARY)return false;
        auto item=items->GetDictionary(i);
        if(item->GetSize()!=2||item->GetType("title")!=VTYPE_STRING||item->GetString("title").length()>4096||
           item->GetType("url")!=VTYPE_STRING||!acceptable_link(item->GetString("url").ToString()))return false;
    }
    return true;
}
bool relay_bookmarks(const std::shared_ptr<Shared>& s,bool request,const std::string& body) {
    auto value=CefParseJSON(body,JSON_PARSER_RFC);
    if(!value||value->GetType()!=VTYPE_DICTIONARY||!bookmark_message(value->GetDictionary(),request))return false;
    // Serialize the validated fields again. Only the two packaged origins can
    // exchange this event, and the Research pane owns all saved-link storage.
    const auto detail=CefWriteJSON(value,JSON_WRITER_DEFAULT).ToString();
    return post(TID_UI,[s,request,detail]{
        if(s->closing)return;
        const int target=request?s->research_id:s->toolbar_id;
        if(!target)return;
        const std::string name=request?"appa-bookmarks-request":"appa-bookmarks-result";
        run_script(CefBrowserHost::GetBrowserByIdentifier(target),request?research:toolbar,
                   "window.dispatchEvent(new CustomEvent('"+name+"',{detail:"+detail+"}));");
    });
}
class Resource final: public CefResourceHandler {
public:
    Resource(std::shared_ptr<Shared> s,bool bar,bool privileged,std::string route):
        s_(std::move(s)),bar_(bar),privileged_(privileged),key_(std::move(route)){}
    bool Open(Request req,bool& immediate,Callback cb) override {
        immediate=true;
        if(s_->closing||key_.empty())return true;
        const auto method=req->GetMethod().ToString();
        auto asset=s_->assets.find(req->GetURL().ToString());
        if(asset!=s_->assets.end()&&method=="GET"){
            reply_={200,asset->second.mime,asset->second.bytes};return true;
        }
        if(!privileged_)return true;
        std::string body;
        const bool bookmarks=key_==(bar_?"/native/bookmarks":"/native/bookmarks-result");
        const size_t limit=bookmarks?512u*1024u:input_limit;
        if(method=="POST" && (req->GetHeaderByName("Content-Type")!="application/json"||!body_bytes(req,body,limit))) {
            reply_.status=415;return true;
        }
        if(bookmarks){
            if(method=="POST"&&relay_bookmarks(s_,bar_,body))reply_={200,"application/json","{}"};
            return true;
        }
        if(key_=="/native/ready"&&method=="POST"&&body=="{}"){
            auto s=s_;auto bar=bar_;
            post(TID_UI,[s,bar]{
                (bar?s->toolbar_ready:s->research_ready)=true;maybe_ready(s);
            });
            reply_={200,"application/json","{}"};return true;
        }
        if((bar_&&key_=="/native/painted")||(!bar_&&key_=="/native/passage-result")){
            if(method!="POST"||body.size()>8192)return true;
            auto value=CefParseJSON(body,JSON_PARSER_RFC);
            if(!value||value->GetType()!=VTYPE_DICTIONARY)return true;
            auto d=value->GetDictionary();
            auto e=event(bar_?"painted":"passageResult");
            if(bar_){
                if(d->GetSize()!=1||!nonnegative(d,"transitionId"))return true;
                e->SetInt("transitionId",d->GetInt("transitionId"));
            }else{
                if(d->GetSize()!=3||!nonnegative(d,"tab")||d->GetInt("tab")==0||d->GetType("ok")!=VTYPE_BOOL||
                   d->GetType("error")!=VTYPE_STRING||d->GetString("error").length()>1024)return true;
                e->SetInt("tab",d->GetInt("tab"));
                e->SetBool("ok",d->GetBool("ok"));
                e->SetString("error",d->GetString("error"));
            }
            auto s=s_;post(TID_UI,[s,e]{if(!s->closing)s->cfg.emit(e);});
            reply_={200,"application/json","{}"};return true;
        }
        if(bar_&&key_=="/native/navigation"&&method=="POST") {
            if(body.size()>12000)return true;
            auto v=CefParseJSON(body,JSON_PARSER_RFC);
            if(!v||v->GetType()!=VTYPE_DICTIONARY)return true;
            auto d=v->GetDictionary();
            auto a=d->GetString("action").ToString();
            const bool with_text=a=="go"||a=="find-next"||a=="find-previous"||a=="show-saved"||a=="explore-search";
            const bool with_tab=d->HasKey("tab");
            if(!actions.contains(a)||d->GetSize()!=1u+with_text+with_tab)return true;
            if(with_tab&&(!nonnegative(d,"tab")||d->GetInt("tab")==0))return true;
            if(a=="select-tab"&&!with_tab)return true;
            if(with_text&&(d->GetType("url")!=VTYPE_STRING||d->GetString("url").length()>(a=="show-saved"?300u:8192u)))return true;
            auto e=event("uiAction");e->SetString("action",a);
            if(with_text)e->SetString("url",d->GetString("url"));
            if(with_tab)e->SetInt("tab",d->GetInt("tab"));
            auto s=s_;post(TID_UI,[s,e]{if(!s->closing)s->cfg.emit(e);});
            reply_={200,"application/json","{}"};return true;
        }
        if(bar_||!(method=="GET"?get_routes.contains(key_):method=="POST"&&post_routes.contains(key_)))return true;
        if(s_->active_api.fetch_add(1)>=12){--s_->active_api;reply_.status=429;return true;}
        CefRefPtr<Resource> self=this;
        immediate=false;
        if(!post(TID_FILE_USER_BLOCKING,[self,cb,method,body=std::move(body)]{
            self->reply_=local_api(self->s_->cfg,method,self->key_,body);
            if(self->reply_.status==200&&(self->key_=="/api/session"||self->key_=="/api/status")){
                auto v=CefParseJSON(self->reply_.body,JSON_PARSER_RFC);
                if(v&&v->GetType()==VTYPE_DICTIONARY){
                    auto r=v->GetDictionary();auto session=r->GetDictionary("session");
                    bool session_ok=self->key_=="/api/session"&&session&&session->GetString("scope")=="search";
                    bool status_ok=self->key_=="/api/status"&&r->HasKey("staged_search");
                    auto s=self->s_;
                    post(TID_UI,[s,session_ok,status_ok]{s->session_ok|=session_ok;s->status_ok|=status_ok;maybe_ready(s);});
                }
            }
            --self->s_->active_api;
            cb->Continue();
        })){--s_->active_api;immediate=true;reply_.status=503;}
        return true;
    }
    void GetResponseHeaders(CefRefPtr<CefResponse> out,int64_t& length,CefString&) override {
        out->SetStatus(reply_.status);out->SetMimeType(reply_.mime);
        if(reply_.mime.starts_with("text/")||reply_.mime=="application/json")out->SetCharset("utf-8");
        CefResponse::HeaderMap h;
        h.emplace("Content-Security-Policy",bar_?toolbar_csp:key_=="/import-worker.js"?worker_csp:research_csp);
        h.emplace("X-Content-Type-Options","nosniff");h.emplace("Cross-Origin-Resource-Policy","same-origin");
        h.emplace("Referrer-Policy","no-referrer");h.emplace("Cache-Control","no-store");out->SetHeaderMap(h);
        length=static_cast<int64_t>(reply_.body.size());
    }
    bool Read(void* out,int n,int& copied,CefRefPtr<CefResourceReadCallback>) override {
        copied=static_cast<int>(std::min<size_t>(n,reply_.body.size()-offset_));
        if(copied)std::memcpy(out,reply_.body.data()+offset_,copied);
        offset_+=copied;return copied>0;
    }
    void Cancel() override {}
private:
    std::shared_ptr<Shared> s_;bool bar_,privileged_;std::string key_;
    Reply reply_;size_t offset_=0;
    IMPLEMENT_REFCOUNTING(Resource);
};
class Route final: public CefResourceRequestHandler {
public:
    Route(std::shared_ptr<Shared> s,bool bar,bool allow,std::string key):
        s_(std::move(s)),bar_(bar),allow_(allow),key_(std::move(key)){}
    CefRefPtr<CefResourceHandler> GetResourceHandler(Browser,Frame,Request) override{
        return new Resource(s_,bar_,allow_,key_);
    }
    void OnProtocolExecution(Browser,Frame,Request,bool& allow) override {allow=false;}
private:
    std::shared_ptr<Shared>s_;bool bar_,allow_;std::string key_;
    IMPLEMENT_REFCOUNTING(Route);
};

class Pane final: public CefClient,public CefLifeSpanHandler,public CefRequestHandler,
        public CefRequestContextHandler,public CefLoadHandler,public CefPermissionHandler,
        public CefDownloadHandler,public CefContextMenuHandler,public CefDragHandler,
        public CefDialogHandler,public CefJSDialogHandler,public CefKeyboardHandler {
public:
    Pane(std::shared_ptr<Shared> s,bool bar):s_(std::move(s)),bar_(bar),origin_(bar?toolbar:research){}
    CefRefPtr<CefLifeSpanHandler> GetLifeSpanHandler() override{return this;}
    CefRefPtr<CefRequestHandler> GetRequestHandler() override{return this;}
    CefRefPtr<CefLoadHandler> GetLoadHandler() override{return this;}
    CefRefPtr<CefPermissionHandler> GetPermissionHandler() override{return this;}
    CefRefPtr<CefDownloadHandler> GetDownloadHandler() override{return this;}
    CefRefPtr<CefDialogHandler> GetDialogHandler() override{return this;}
    CefRefPtr<CefContextMenuHandler> GetContextMenuHandler() override{return this;}
    CefRefPtr<CefDragHandler> GetDragHandler() override{return this;}
    CefRefPtr<CefJSDialogHandler> GetJSDialogHandler() override{return this;}
    CefRefPtr<CefKeyboardHandler> GetKeyboardHandler() override{return this;}
    void Create(){
        CefRequestContextSettings c;
        if(!bar_&&!s_->cfg.research_cache.empty())CefString(&c.cache_path)=s_->cfg.research_cache.string();
        auto ctx=CefRequestContext::CreateContext(c,this);
        CefWindowInfo wi;wi.SetAsChild(s_->cfg.owner,CefRect(0,0,1,1));
        wi.runtime_style=CEF_RUNTIME_STYLE_ALLOY;
        CefBrowserSettings prefs;
        prefs.javascript_close_windows=STATE_DISABLED;prefs.javascript_access_clipboard=STATE_DISABLED;prefs.javascript_dom_paste=STATE_DISABLED;
        if(!CefBrowserHost::CreateBrowser(wi,this,origin_+"/",prefs,nullptr,ctx))throw std::runtime_error("Could not create private Appa view");
    }
    void Layout(CefRect r,bool visible) {
        bounds_=r;visible_=visible;
        if(!b_)return;
        auto hwnd=b_->GetHost()->GetWindowHandle();
        linux_layout(hwnd,r.x,r.y,r.width,r.height,visible);
        b_->GetHost()->NotifyMoveOrResizeStarted();
    }
    void Script(const std::string& js) {
        run_script(b_,origin_,js);
    }
    void FocusControl(const char* name){
        if(!bar_||!b_||!visible_||!linux_focused(s_->cfg.owner))return;
        b_->GetHost()->SetFocus(true);
        Script(std::string("window.dispatchEvent(new Event('")+name+"'));");
    }
    void Close(){if(b_)b_->GetHost()->CloseBrowser(true);}
    void OnAfterCreated(Browser b) override{
        if(b_||s_->closing){b->GetHost()->CloseBrowser(true);return;}
        b_=b;
        (bar_?s_->toolbar_id:s_->research_id)=b->GetIdentifier();
        Layout(bounds_,visible_);
    }
    void OnBeforeClose(Browser b) override{
        if(b_&&b_->IsSame(b)){
            (bar_?s_->toolbar_id:s_->research_id)=0;
            b_=nullptr;
            if(++s_->closed==2)s_->cfg.emit(event("trustedClosed"));
        }
    }
    void OnRenderProcessTerminated(Browser,TerminationStatus,int,const CefString&) override{
        if(!s_->closing)s_->cfg.emit(event("trustedFailure"));
    }
    void Link(const std::string& u,bool gesture) {
        if(!bar_&&gesture&&acceptable_link(u)){
            auto e=event("workspaceLink");e->SetString("url",u);s_->cfg.emit(e);
        }
    }
    bool OnBeforeBrowse(Browser,Frame f,Request req,bool gesture,bool redirect) override {
        const auto u=req->GetURL().ToString();
        if(!redirect&&f->IsMain()&&req->GetMethod()=="GET"&&is_page(u,origin_))return false;
        if(!redirect&&f->IsMain())Link(u,gesture);
        return true;
    }
    bool OnBeforePopup(Browser,Frame,int,const CefString& u,const CefString&,cef_window_open_disposition_t,
        bool gesture,const CefPopupFeatures&,CefWindowInfo&,CefRefPtr<CefClient>&,CefBrowserSettings&,Dict&,bool*) override {
        Link(u.ToString(),gesture);return true;
    }
    bool OnOpenURLFromTab(Browser,Frame,const CefString& u,cef_window_open_disposition_t,bool gesture) override{
        Link(u.ToString(),gesture);return true;
    }
    CefRefPtr<CefResourceRequestHandler> GetResourceRequestHandler(Browser,Frame f,Request req,
            bool navigating,bool downloading,const CefString& initiator,bool& disable) override {
        const auto u=req->GetURL().ToString(),source=initiator.ToString(),prefix=origin_+"/";
        if(!bar_&&downloading&&u.starts_with("blob:"+prefix)&&source==origin_){disable=false;return nullptr;}
        disable=true;  // No HTTP, DNS, file or external protocol fallback.
        std::string route;
        bool privileged=false;
        const bool root_document=navigating&&u==prefix&&req->GetMethod()=="GET"&&req->GetResourceType()==RT_MAIN_FRAME;
        if(u.starts_with(prefix)&&u.size()<=256&&(root_document||source.empty()||source==origin_)) {
            std::string local=u.substr(origin_.size());
            auto kind=req->GetResourceType();
            const auto found=s_->assets.find(u);
            bool match=false;
            if(found!=s_->assets.end()){
                const auto& mime=found->second.mime;
                if(local=="/")match=kind==RT_MAIN_FRAME;
                else if(mime=="text/javascript")match=kind==RT_SCRIPT||(!bar_&&(((local=="/import-worker.js"||local=="/library.js")&&kind==RT_WORKER)||kind==RT_XHR));
                else if(mime=="text/css")match=kind==RT_STYLESHEET;
                else if(mime.starts_with("image/"))match=kind==RT_IMAGE||kind==RT_FAVICON||kind==RT_SUB_RESOURCE;
                else if(local=="/manifest.webmanifest")match=kind!=RT_MAIN_FRAME&&kind!=RT_SUB_FRAME;
            }else if(kind==RT_XHR&&f&&f->IsMain()&&is_page(f->GetURL().ToString(),origin_)){
                privileged=local=="/native/ready"||local==(bar_?"/native/bookmarks":"/native/bookmarks-result")||
                    local==(bar_?"/native/painted":"/native/passage-result")||
                    (bar_?local=="/native/navigation":get_routes.contains(local)||post_routes.contains(local));
                match=privileged;
            }
            if(match)route=std::move(local);
        }
        return new Route(s_,bar_,privileged,std::move(route));
    }
    bool OnRequestMediaAccessPermission(Browser,Frame,const CefString&,uint32_t,CefRefPtr<CefMediaAccessCallback> cb) override{cb->Cancel();return true;}
    bool OnShowPermissionPrompt(Browser,uint64_t,const CefString&,uint32_t,CefRefPtr<CefPermissionPromptCallback> cb) override{cb->Continue(CEF_PERMISSION_RESULT_DENY);return true;}
    bool OnSelectClientCertificate(Browser,bool,const CefString&,int,const X509CertificateList&,CefRefPtr<CefSelectClientCertificateCallback> cb) override{cb->Select(nullptr);return true;}
    bool GetAuthCredentials(Browser,const CefString&,bool,const CefString&,int,const CefString&,const CefString&,CefRefPtr<CefAuthCallback> cb) override{cb->Cancel();return true;}
    void OnBeforeContextMenu(Browser,Frame,CefRefPtr<CefContextMenuParams>,CefRefPtr<CefMenuModel> m) override{m->Clear();}
    bool OnDragEnter(Browser,CefRefPtr<CefDragData>,DragOperationsMask) override{return true;}
    bool OnPreKeyEvent(Browser,const CefKeyEvent& e,CefEventHandle,bool*) override{
        if(e.type!=KEYEVENT_RAWKEYDOWN)return false;
        if(const auto action=Shortcut(e,bar_)){
            if(!(e.modifiers&EVENTFLAG_IS_REPEAT)){
                auto a=event("uiAction");a->SetString("action",action);s_->cfg.emit(a);
            }
            return true;
        }
        return e.windows_key_code==VK_F12||(e.modifiers&EVENTFLAG_CONTROL_DOWN&&e.modifiers&EVENTFLAG_SHIFT_DOWN&&
                   (e.windows_key_code=='I'||e.windows_key_code=='J'||e.windows_key_code=='C'));
    }
    bool OnJSDialog(Browser,const CefString& u,JSDialogType type,const CefString&,const CefString&,
            CefRefPtr<CefJSDialogCallback>,bool& suppress) override{
        if(!bar_&&is_page(u.ToString(),origin_)&&type==JSDIALOGTYPE_CONFIRM)return false;
        suppress=true;return false;
    }
    bool OnBeforeUnloadDialog(Browser,const CefString&,bool,CefRefPtr<CefJSDialogCallback> cb) override{cb->Continue(true,"");return true;}
    bool OnFileDialog(Browser b,FileDialogMode mode,const CefString&,const CefString&,
            const std::vector<CefString>&,const std::vector<CefString>&,const std::vector<CefString>&,
            CefRefPtr<CefFileDialogCallback> cb) override {
        if(!bar_&&visible_&&is_page(b->GetMainFrame()->GetURL().ToString(),origin_)&&
            (mode==FILE_DIALOG_OPEN||mode==FILE_DIALOG_SAVE))return false;
        cb->Cancel();return true;
    }
    bool CanDownload(Browser,const CefString& url,const CefString& method) override{
        return !bar_&&visible_&&method=="GET"&&url.ToString().starts_with("blob:"+research+"/");
    }
    bool OnBeforeDownload(Browser,CefRefPtr<CefDownloadItem> d,const CefString& name,
            CefRefPtr<CefBeforeDownloadCallback> cb) override {
        static const std::regex filename(R"(appa-saved-links-[0-9]{4}-[0-9]{2}-[0-9]{2}\.json)");
        const bool links=d->GetMimeType()=="application/json"&&std::regex_match(name.ToString(),filename);
        const bool passages=d->GetMimeType()=="text/plain"&&name=="appa-passages.txt";
        if(!bar_&&visible_&&d->GetURL().ToString().starts_with("blob:"+research+"/")&&(links||passages))cb->Continue(name,true);
        return true;
    }
private:
    std::shared_ptr<Shared>s_;bool bar_;std::string origin_;Browser b_;
    CefRect bounds_{0,0,1,1};bool visible_=false;
    IMPLEMENT_REFCOUNTING(Pane);
};
void add(Shared& s,const std::string& origin,const std::string& route,const fs::path& item,const std::string& mime){
    const auto file=s.cfg.assets/item;
    std::ifstream f(file,std::ios::binary|std::ios::ate);
    if(!f||f.tellg()<0||f.tellg()>4*1024*1024)throw std::runtime_error("Missing or oversized packaged UI asset");
    std::string bytes(static_cast<size_t>(f.tellg()),'\0');f.seekg(0);
    if(!f.read(bytes.data(),bytes.size()))throw std::runtime_error("Cannot read packaged UI asset");
    s.assets.emplace(origin+route,Asset{item.generic_string(),mime,std::move(bytes)});
}
}
const char* Shortcut(const CefKeyEvent& key,bool web) {
    const bool ctrl=(key.modifiers&EVENTFLAG_CONTROL_DOWN)!=0;
    const bool alt=(key.modifiers&EVENTFLAG_ALT_DOWN)!=0;
    const bool shift=(key.modifiers&EVENTFLAG_SHIFT_DOWN)!=0;
    const int vk=key.windows_key_code;
    if(ctrl&&!alt){
        if(vk=='T')return shift?"reopen-tab":"new-tab";
        if(vk==VK_TAB)return shift?"previous-tab":"next-tab";
        if(!shift&&vk=='L')return "address-focus";
        if(!web)return nullptr;
        if(vk==VK_OEM_PLUS||vk==VK_ADD)return "zoom-in";
        if(vk==VK_OEM_MINUS||vk==VK_SUBTRACT)return "zoom-out";
        if(!shift&&(vk=='0'||vk==VK_NUMPAD0))return "zoom-reset";
        if(!shift&&vk=='W')return "close-tab";
        if(!shift&&vk=='F')return "find";
        if(!shift&&vk=='R')return "reload";
    }
    if(!web||ctrl||shift)return nullptr;
    if(alt&&vk==VK_LEFT)return "back";
    if(alt&&vk==VK_RIGHT)return "forward";
    if(!alt&&vk==VK_F5)return "reload";
    if(!alt&&vk==VK_F11)return "expand";
    return nullptr;
}
struct TrustedViews::Impl {
    std::shared_ptr<Shared> s;
    CefRefPtr<Pane> bar,workspace;
    explicit Impl(TrustedConfig c):s(std::make_shared<Shared>(std::move(c))) {
        const std::regex token("[A-Za-z0-9_-]{43}");
        if(!s->cfg.owner||!s->cfg.assets.is_absolute()||s->cfg.api_port<1||s->cfg.api_port>65535||
           !s->cfg.emit||!std::regex_match(s->cfg.session_token,token)||!std::regex_match(s->cfg.csrf_token,token))
            throw std::runtime_error("Invalid trusted view bootstrap");
        add(*s,toolbar,"/","chrome.html","text/html");
        add(*s,toolbar,"/chrome.js","chrome.js","text/javascript");add(*s,toolbar,"/navigation.js","navigation.js","text/javascript");
        add(*s,toolbar,"/chrome.css","chrome.css","text/css");
        add(*s,research,"/","web/index.html","text/html");
        for(auto n:{"app.js","theme.js","library.js","import-worker.js"})add(*s,research,std::string("/")+n,fs::path("web")/n,"text/javascript");
        add(*s,research,"/native-ready.js","web/native-ready.js","text/javascript");
        if(s->cfg.verify_import)s->assets.at(research+"/native-ready.js").bytes.insert(0,"const verifyNativeImport=true;\n");
        add(*s,research,"/style.css","web/style.css","text/css");
        add(*s,research,"/manifest.webmanifest","web/manifest.webmanifest","application/manifest+json");
        for(auto n:{"appa.svg","appa-compact.svg","appa-original.png","appa-192.png","appa-512.png","appa.ico"}){
            std::string a=n;
            add(*s,research,"/icons/"+a,fs::path("web/icons")/n,a.ends_with(".svg")?"image/svg+xml":a.ends_with(".ico")?"image/x-icon":"image/png");
        }
        bar=new Pane(s,true);workspace=new Pane(s,false);
    }
};
TrustedViews::TrustedViews(TrustedConfig c):impl_(std::make_unique<Impl>(std::move(c))){}
TrustedViews::~TrustedViews()=default;
void TrustedViews::Create(){impl_->bar->Create();impl_->workspace->Create();}
void TrustedViews::Layout(CefRect bar,CefRect workspace,bool shown){
    impl_->workspace->Layout(workspace,shown);impl_->bar->Layout(bar,true);
}
void TrustedViews::ToolbarState(Dict d){
    if(!d)return;
    auto text=json_text(d);
    if(text.size()<=64*1024)impl_->bar->Script("window.dispatchEvent(new CustomEvent('appa-state',{detail:"+text+"}));");
}
void TrustedViews::AddressFocus(){impl_->bar->FocusControl("appa-address-focus");}
void TrustedViews::FindFocus(){impl_->bar->FocusControl("appa-find-focus");}
void TrustedViews::SavePassage(Dict request){
    auto detail=CefDictionaryValue::Create();
    detail->SetInt("tab",request->GetInt("tab"));
    detail->SetString("url",request->GetString("url"));
    detail->SetString("text",request->GetString("text"));
    impl_->workspace->Script("window.dispatchEvent(new CustomEvent('appa-save-passage',{detail:"+json_text(detail)+"}));");
}
void TrustedViews::ShowSaved(const std::string& query){
    auto detail=CefDictionaryValue::Create();
    detail->SetString("query",query);
    impl_->workspace->Script("window.dispatchEvent(new CustomEvent('appa-show-saved',{detail:"+json_text(detail)+"}));");
}
void TrustedViews::ExploreSearch(const std::string& query){
    auto detail=CefDictionaryValue::Create();
    detail->SetString("query",query);
    impl_->workspace->Script("window.dispatchEvent(new CustomEvent('appa-explore-search',{detail:"+json_text(detail)+"}));");
}
void TrustedViews::Close(){impl_->s->closing=true;impl_->bar->Close();impl_->workspace->Close();}
}
