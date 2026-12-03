package dev.jimnet.appa;

import android.app.*;
import android.content.*;
import android.graphics.Bitmap;
import android.net.http.SslError;
import android.os.Build;
import android.os.Message;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.webkit.*;
import android.widget.*;
import android.net.Uri;
import java.io.*;
import java.net.URI;
import java.util.*;
import org.json.*;

final class SafeWeb {
    final AppaActivity a; final Protection guard;
    final List<Tab> tabs=new ArrayList<>(); Tab active;
    FrameLayout viewport; EditText address;TextView origin,notice;LinearLayout bar;
    private boolean visible,updating;
    static final class Tab {Browser w;String committed="",title="",blocked="",draft="";boolean awaiting=true;}
    // This check evaluates the resolver's answers. Android WebView owns its
    // transport, so Java cannot attest which address Chromium actually used.
    static final class NetworkGate extends ServiceWorkerClient {
        final Protection guard;
        final Map<String,Lookup> cache=new LinkedHashMap<>();
        static final class Lookup {final long when;final java.net.InetAddress[] addresses;Lookup(long t,java.net.InetAddress[] p){when=t;addresses=p;}}
        NetworkGate(Protection p){guard=p;}
        String blocked(WebResourceRequest r){
            String url=r.getUrl().toString();
            if(!r.isForMainFrame()&&("data".equals(r.getUrl().getScheme())||"blob".equals(r.getUrl().getScheme())))return null;
            String why=guard.reason(url);if(why!=null)return why;
            try{
                String h=Protection.ascii(r.getUrl().getHost()).toLowerCase(Locale.ROOT);
                Lookup record;synchronized(cache){record=cache.get(h);}
                long now=android.os.SystemClock.elapsedRealtime();
                if(record==null||now-record.when>30000){record=new Lookup(now,java.net.InetAddress.getAllByName(h));
                    synchronized(cache){if(cache.size()>=256)cache.remove(cache.keySet().iterator().next());cache.put(h,record);}}
                if(record.addresses.length==0)return "Website address could not be verified.";
                for(java.net.InetAddress ip:record.addresses)if(!guard.allowsAddress(ip))return "Appa blocked a restricted network address.";
                return null;
            }catch(Exception e){return "Website address could not be verified.";}
        }
        @Override public WebResourceResponse shouldInterceptRequest(WebResourceRequest request){return blocked(request)==null?null:denied();}
    }
    final NetworkGate network;
    SafeWeb(AppaActivity a,Protection guard){this.a=a;this.guard=guard;this.network=new NetworkGate(guard);
        ServiceWorkerController c=ServiceWorkerController.getInstance();c.getServiceWorkerWebSettings().setAllowFileAccess(false);c.getServiceWorkerWebSettings().setAllowContentAccess(false);c.setServiceWorkerClient(network);}
    void attach(LinearLayout main){
        visible=true;bar=a.column();bar.setBackgroundColor(AppaActivity.PANEL);a.horizontal(bar,6);
        LinearLayout line=a.row();address=a.field("Appa · search or HTTPS address",active==null?"":active.draft,3600);address.setImeOptions(EditorInfo.IME_ACTION_GO);address.setSelectAllOnFocus(true);
        address.setOnEditorActionListener((v,id,event)->{
            if(event!=null){
                int key=event.getKeyCode();
                if(key!=KeyEvent.KEYCODE_ENTER&&key!=KeyEvent.KEYCODE_NUMPAD_ENTER)return false;
                if(event.getAction()==KeyEvent.ACTION_DOWN&&event.getRepeatCount()==0)submit();
                return true;
            }
            if(id!=EditorInfo.IME_ACTION_GO&&id!=EditorInfo.IME_ACTION_SEARCH)return false;
            submit();return true;
        });
        a.flex(line,address);line.addView(a.button("Go",this::submit));Button tools=a.button("⋮",()->tools());tools.setContentDescription("Page actions and tabs");line.addView(tools);bar.addView(line);
        origin=a.text("",12,AppaActivity.AQUA);origin.setSingleLine();origin.setEllipsize(android.text.TextUtils.TruncateAt.START);origin.setTextDirection(View.TEXT_DIRECTION_LTR);bar.addView(origin);main.addView(bar);
        notice=a.text("",15,AppaActivity.MUTED);a.pad(notice,8);main.addView(notice);viewport=new FrameLayout(a);main.addView(viewport,new LinearLayout.LayoutParams(-1,0,1));
        if(active==null){active=create();tabs.add(active);}show(active);
    }
    void submit(){String value=address.getText().toString().trim();if(value.isEmpty())return;
        if(value.matches("(?is)^[a-z][a-z0-9+.-]*:.*")){go(value);return;}
        if(value.contains("/")||value.contains("\\")||value.contains("@")||(!value.contains(" ")&&value.contains("."))){go("https://"+value);return;}
        // All ordinary words enter Appa Explore. Never turn a rejected URL into a search.
        if(!value.matches("[\\p{L}\\p{M}\\p{N}\\p{Zs}’'?,()\\-]+")||value.length()>360||value.matches("(?is).*\\b(password|passwd|secret|token|bearer|authorization|otp|private key)\\b.*")){info("Enter a public HTTPS address or ordinary search words.");return;}
        a.open("Explore");a.query.setText(value);a.query.setSelection(value.length());a.search();
    }
    void info(String s){if(notice!=null){notice.setText(s);notice.setVisibility(s.isEmpty()?View.GONE:View.VISIBLE);}}
    String site(String url){try{return Protection.ascii(Uri.parse(url).getHost()).toLowerCase(Locale.ROOT);}catch(Exception e){return "";}}
    void go(String url){if(active==null)return;String reason=guard.reason(url);if(reason!=null){block(active,reason);return;}
        a.hideKeyboard();address.clearFocus();active.blocked="";active.awaiting=true;active.w.setVisibility(View.INVISIBLE);active.draft=url;address.setText(url);origin.setText("Opening "+site(url));info("");active.w.loadUrl(url);}
    void block(Tab t,String why){t.w.stopLoading();t.blocked=why;t.awaiting=true;t.draft="";t.w.setVisibility(View.INVISIBLE);if(visible&&t==active){address.setText("");origin.setText("Appa · page blocked");info(why);}}
    void show(Tab t){if(viewport==null)return;active=t;viewport.removeAllViews();if(t.w.getParent()!=null)((ViewGroup)t.w.getParent()).removeView(t.w);viewport.addView(t.w,new FrameLayout.LayoutParams(-1,-1));t.w.onResume();
        t.w.setVisibility(t.blocked.isEmpty()&&!t.awaiting?View.VISIBLE:View.INVISIBLE);address.setText(t.draft.isEmpty()?t.committed:t.draft);
        origin.setText(t.blocked.isEmpty()?(t.committed.isEmpty()?"Appa · new tab":site(t.committed)):"Appa · page blocked");
        info(t.blocked.isEmpty()?(t.committed.isEmpty()&&!t.w.isShown()?"Open an HTTPS site or enter words to search in Appa.":""):t.blocked);}
    void tools(){String[] labels={"New tab","Switch tab ("+tabs.size()+")","Close tab","Back","Forward","Reload","Bookmark page","Save selected text","Find on page"};new AlertDialog.Builder(a).setTitle("Page actions").setItems(labels,(d,i)->{
        if(i==0){if(tabs.size()>=8){a.toast("Close a tab before opening another.");return;}remember();Tab t=create();tabs.add(t);show(t);address.requestFocus();}
        if(i==1){String[] titles=new String[tabs.size()];for(int n=0;n<titles.length;n++){Tab t=tabs.get(n);String h=site(t.committed);titles[n]=(t==active?"● ":"")+(h.isEmpty()?"New tab":h+(t.title.isEmpty()?"":" · "+t.title));}new AlertDialog.Builder(a).setTitle("Tabs").setItems(titles,(x,n)->{remember();show(tabs.get(n));}).show();}
        if(i==2){Tab old=active;int n=tabs.indexOf(old);tabs.remove(old);viewport.removeView(old.w);old.w.stopLoading();old.w.destroy();if(tabs.isEmpty())tabs.add(create());show(tabs.get(Math.min(n,tabs.size()-1)));}
        if(i==3&&!back())a.toast("No earlier page.");if(i==4&&active.w.canGoForward()){active.blocked="";active.w.goForward();}
        if(i==5&&!active.committed.isEmpty())go(active.committed);
        if(i==6&&!active.awaiting&&active.blocked.isEmpty())a.save(active.title,active.committed,"");
        if(i==7)saveSelection(active);if(i==8){EditText q=a.field("Find text","",256);new AlertDialog.Builder(a).setTitle("Find on page").setView(q).setPositiveButton("Find",(x,w)->active.w.findAllAsync(q.getText().toString())).setNegativeButton("Cancel",null).show();}
    }).show();}
    boolean back(){if(active==null)return false;if(!active.blocked.isEmpty()){active.blocked="";if(!active.committed.isEmpty()){go(active.committed);return true;}show(active);return true;}
        if(active.w.canGoBack()){active.w.goBack();return true;}return false;}
    void saveSelection(Tab t){if(t!=active||t.awaiting||!t.blocked.isEmpty()||t.committed.isEmpty()){a.toast("Select text on a loaded page first.");return;}
        final String expected=t.committed;t.w.evaluateJavascript("(function(){return [location.href,String(window.getSelection()).slice(0,8000)]})()",value->{
            try{JSONArray r=new JSONArray(value);if(!visible||t!=active||t.awaiting||!expected.equals(t.w.getUrl())||!expected.equals(r.optString(0))){a.toast("The page changed. Select the text again.");return;}
                String str=r.optString(1,"").trim();if(str.isEmpty()){a.toast("Select some text on this page first.");return;}a.save(t.title,expected,str);
            }catch(Exception e){a.toast("Could not read the selection.");}
        });}
    static WebResourceResponse denied(){return new WebResourceResponse("text/plain","utf-8",403,"Blocked",Collections.singletonMap("Cache-Control","no-store"),new ByteArrayInputStream(new byte[0]));}
    Tab create(){final Tab t=new Tab();Browser w=new Browser(a,t);t.w=w;
        WebSettings s=w.getSettings();s.setJavaScriptEnabled(true);s.setDomStorageEnabled(true);s.setAllowFileAccess(false);s.setAllowContentAccess(false);s.setAllowFileAccessFromFileURLs(false);s.setAllowUniversalAccessFromFileURLs(false);s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);s.setSafeBrowsingEnabled(true);s.setGeolocationEnabled(false);s.setJavaScriptCanOpenWindowsAutomatically(false);s.setSupportMultipleWindows(true);s.setMediaPlaybackRequiresUserGesture(true);s.setSupportZoom(true);s.setBuiltInZoomControls(true);s.setDisplayZoomControls(false);s.setUseWideViewPort(true);s.setLoadWithOverviewMode(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(w,false);w.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        s.setDisabledActionModeMenuItems(WebSettings.MENU_ITEM_WEB_SEARCH|WebSettings.MENU_ITEM_PROCESS_TEXT);
        w.setDownloadListener((u,ua,cd,mime,len)->a.toast("Web downloads are unavailable in this Android preview."));
        w.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r){String reason=guard.reason(r.getUrl().toString());if(reason==null)return false;if(r.isForMainFrame())block(t,reason);return true;}
            @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest r){
                String why=network.blocked(r);if(why==null)return null;
                if(r.isForMainFrame()){String u=r.getUrl().toString();v.post(()->{if(tabs.contains(t)&&u.equals(v.getUrl()))block(t,why);});}return denied();}
            @Override public void onPageStarted(WebView v,String url,Bitmap icon){String why=guard.reason(url);if(why!=null){block(t,why);return;}
                t.awaiting=true;t.blocked="";v.setVisibility(View.INVISIBLE);if(t==active&&visible){origin.setText("Opening "+site(url));info("");}}
            @Override public void onPageCommitVisible(WebView v,String url){String why=guard.reason(url);if(why!=null){block(t,why);return;}if(!t.blocked.isEmpty()||!url.equals(v.getUrl()))return;t.awaiting=false;t.committed=url;t.draft=url;
                if(t==active&&visible){v.setVisibility(View.VISIBLE);origin.setText(site(url));if(!address.hasFocus())address.setText(url);info("");}}
            @Override public void doUpdateVisitedHistory(WebView v,String url,boolean reload){if(!t.awaiting&&t.blocked.isEmpty()&&url.equals(v.getUrl())){String why=guard.reason(url);if(why!=null){block(t,why);return;}if(site(t.committed).equals(site(url))){t.committed=url;t.draft=url;if(visible&&t==active&&!address.hasFocus())address.setText(url);}}}
            @Override public void onReceivedSslError(WebView v,SslErrorHandler h,SslError e){h.cancel();block(t,"The secure connection could not be verified.");}
            @Override public void onReceivedHttpAuthRequest(WebView v,HttpAuthHandler h,String host,String realm){h.cancel();}
            @Override public void onReceivedClientCertRequest(WebView v,ClientCertRequest r){r.cancel();}
            @Override public void onSafeBrowsingHit(WebView v,WebResourceRequest r,int threat,SafeBrowsingResponse action){action.backToSafety(false);if(r.isForMainFrame())block(t,"Android Safe Browsing blocked this page.");}
            @Override public void onReceivedError(WebView v,WebResourceRequest r,WebResourceError e){if(r.isForMainFrame()&&r.getUrl().toString().equals(v.getUrl())&&t.blocked.isEmpty())block(t,"This page could not be opened. Check the address and connection.");}
            @Override public boolean onRenderProcessGone(WebView v,RenderProcessGoneDetail detail){int index=tabs.indexOf(t);if(index>=0)tabs.remove(t);if(v.getParent()!=null)((ViewGroup)v.getParent()).removeView(v);v.destroy();
                if(active==t){if(tabs.isEmpty())tabs.add(create());active=tabs.get(0);if(visible)show(active);}a.toast("A page stopped. The tab was closed.");return true;}
        });
        w.setWebChromeClient(new WebChromeClient(){
            @Override public void onReceivedTitle(WebView v,String title){t.title=Explore.clip(title,180);}
            @Override public boolean onCreateWindow(WebView v,boolean dialog,boolean gesture,Message result){return false;}
            @Override public void onPermissionRequest(PermissionRequest r){r.deny();}
            @Override public void onGeolocationPermissionsShowPrompt(String o,GeolocationPermissions.Callback cb){cb.invoke(o,false,false);}
            @Override public boolean onShowFileChooser(WebView v,ValueCallback<Uri[]> cb,FileChooserParams params){cb.onReceiveValue(null);return true;}
            @Override public boolean onJsAlert(WebView v,String url,String msg,JsResult r){r.cancel();return true;}
            @Override public boolean onJsConfirm(WebView v,String url,String msg,JsResult r){r.cancel();return true;}
            @Override public boolean onJsPrompt(WebView v,String url,String msg,String d,JsPromptResult r){r.cancel();return true;}
        });return t;}
    final class Browser extends WebView {
        final Tab tab;
        Browser(android.content.Context c,Tab t){super(c);tab=t;}
        @Override public ActionMode startActionMode(final ActionMode.Callback cb,int type){
            return super.startActionMode(new ActionMode.Callback2(){
                final int SAVE=0x00515421;
                public boolean onCreateActionMode(ActionMode mode,Menu menu){boolean ok=cb.onCreateActionMode(mode,menu);if(ok)menu.add(0,SAVE,0,"Save passage");return ok;}
                public boolean onPrepareActionMode(ActionMode m,Menu menu){return cb.onPrepareActionMode(m,menu);}
                public boolean onActionItemClicked(ActionMode m,MenuItem i){if(i.getItemId()==SAVE){saveSelection(tab);return true;}return cb.onActionItemClicked(m,i);}
                public void onDestroyActionMode(ActionMode m){cb.onDestroyActionMode(m);}
                public void onGetContentRect(ActionMode mode,View view,android.graphics.Rect out){if(cb instanceof ActionMode.Callback2)((ActionMode.Callback2)cb).onGetContentRect(mode,view,out);else super.onGetContentRect(mode,view,out);}
            },type);}
    }
    void remember(){if(active!=null&&address!=null){active.draft=address.getText().toString();active.w.onPause();}}
    void hide(){if(!visible)return;remember();visible=false;if(viewport!=null)viewport.removeAllViews();}
    void pause(){if(active!=null)active.w.onPause();}void resume(){if(active!=null)active.w.onResume();}
    void clear(){for(Tab t:tabs){t.w.clearCache(true);t.w.clearHistory();}CookieManager.getInstance().removeAllCookies(null);WebStorage.getInstance().deleteAllData();destroy();}
    void destroy(){visible=false;if(viewport!=null)viewport.removeAllViews();for(Tab t:new ArrayList<>(tabs)){if(t.w.getParent()!=null)((ViewGroup)t.w.getParent()).removeView(t.w);t.w.stopLoading();t.w.destroy();}tabs.clear();active=null;}
}
