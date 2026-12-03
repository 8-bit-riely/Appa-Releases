package dev.jimnet.appa;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.net.Uri;
import android.text.*;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.webkit.*;
import android.widget.*;
import org.json.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public final class AppaActivity extends Activity {
    static final int BG=0xff12151b,PANEL=0xff1c242d,INK=0xffedf4f7,MUTED=0xffb2c0ca,AQUA=0xff70dce9;
    LinearLayout root,main,nav; ScrollView scroll; TextView banner;
    LinearLayout results,choicePanel; EditText query,includes,excludes;
    Spinner count,match,provider; Button searchButton,ruleButton;
    String screen="Explore",q="",message="",include="",exclude="";
    boolean showRules=false,all=false,journals=false,busy=false;
    int limit=3;long generation=0;Protection protection;Explore client;
    final ExecutorService jobs=Executors.newSingleThreadExecutor();
    List<Explore.Row> rows=new ArrayList<>(); final LinkedHashSet<String> picks=new LinkedHashSet<>();
    Map<String,String> answers=new LinkedHashMap<>(); final Set<String> comparisons=new LinkedHashSet<>();
    SharedPreferences pref; JSONArray library; SafeWeb live; String pendingExport=null;

    @Override public void onCreate(Bundle b){
        super.onCreate(b);
        root=column();root.setBackgroundColor(BG);setContentView(root);
        root.setOnApplyWindowInsetsListener((v,i)->{v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());return i;});
        pref=getSharedPreferences("workspace",MODE_PRIVATE);include=pref.getString("include","");exclude=pref.getString("exclude","");
        all=pref.getBoolean("all",false);limit=Math.max(1,Math.min(12,pref.getInt("count",3)));journals=pref.getBoolean("journals",false);
        try{library=new JSONArray(pref.getString("library","[]"));}catch(JSONException e){library=new JSONArray();}
        draw();jobs.execute(()->{try{Protection p=new Protection(getApplicationContext());runOnUiThread(()->{if(isDestroyed())return;protection=p; if(screen.equals("Explore")){searchButton.setEnabled(true);banner.setText(message);}else if(screen.equals("Web"))draw();});}catch(Exception e){runOnUiThread(()->{message="Protection data could not be loaded. Browsing is paused.";if(banner!=null)banner.setText(message);});}});
    }
    int dp(float n){return (int)(n*getResources().getDisplayMetrics().density+0.5f);}
    LinearLayout column(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
    LinearLayout row(){LinearLayout l=new LinearLayout(this);l.setGravity(Gravity.CENTER_VERTICAL);return l;}
    void pad(View v,int n){v.setPadding(dp(n),dp(n),dp(n),dp(n));}
    void horizontal(View v,int n){v.setPadding(dp(n),0,dp(n),0);}
    TextView text(String s,int size,int color){TextView t=new TextView(this);t.setText(s);t.setTextColor(color);t.setTextSize(size);t.setPadding(0,dp(3),0,dp(3));return t;}
    TextView title(String s,int n){TextView t=text(s,n,INK);t.setTypeface(Typeface.SERIF,Typeface.BOLD);return t;}
    Button button(String label,Runnable action){Button v=new Button(this,null,android.R.attr.borderlessButtonStyle);v.setAllCaps(false);v.setMinWidth(dp(44));v.setMinimumWidth(dp(44));v.setMinHeight(dp(44));v.setTextSize(14);v.setTextColor(AQUA);v.setText(label);v.setOnClickListener(w->action.run());return v;}
    void flex(LinearLayout l,View v){l.addView(v,new LinearLayout.LayoutParams(0,-2,1));}
    void gap(LinearLayout l,int h){View v=new View(this);l.addView(v,new LinearLayout.LayoutParams(1,dp(h)));}
    void card(LinearLayout l){GradientDrawable d=new GradientDrawable();d.setColor(PANEL);d.setCornerRadius(dp(10));l.setBackground(d);pad(l,12);}
    EditText field(String hint,String value,int max){EditText e=new EditText(this);e.setSingleLine();e.setTextColor(INK); e.setHintTextColor(MUTED);e.setHint(hint);e.setContentDescription(hint);e.setText(value);e.setTextSize(16);e.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);return e;}
    Spinner spin(String[] options,int index,String label){
        Spinner s=new Spinner(this);ArrayAdapter<String>a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,options);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);s.setAdapter(a);s.setSelection(index);s.setContentDescription(label);return s;
    }
    void toast(String s){Toast.makeText(this,s,Toast.LENGTH_SHORT).show();}
    void hideKeyboard(){View v=getCurrentFocus();if(v!=null)((android.view.inputmethod.InputMethodManager)getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(v.getWindowToken(),0);}
    void rememberDraft(){if(screen.equals("Explore")&&query!=null)q=query.getText().toString();}
    void open(String next){rememberDraft();hideKeyboard();if(live!=null)live.hide();screen=next;draw();}
    void draw(){
        root.removeAllViews();
        main=column();root.addView(main,new LinearLayout.LayoutParams(-1,0,1));
        if(screen.equals("Explore"))drawExplore();else if(screen.equals("Saved"))drawSaved();
        else if(protection==null)main.addView(text("Preparing web protection…",16,MUTED));
        else if(prepareWeb())live.attach(main);
        else main.addView(text("Live Web needs an enabled Android System WebView provider. Enable or update the provider in Android Settings, then open Web again.",16,MUTED));
        nav=row();nav.setBackgroundColor(PANEL);
        for(String label:new String[]{"Explore","Web","Saved"}){Button b=button(label,()->open(label));b.setTextColor(screen.equals(label)?AQUA:MUTED);b.setSelected(screen.equals(label));flex(nav,b);}
        Button more=button("⋯",this::about);more.setContentDescription("Protection and app details");nav.addView(more);root.addView(nav);
    }
    LinearLayout page(){scroll=new ScrollView(this);scroll.setFillViewport(true);main.addView(scroll,new LinearLayout.LayoutParams(-1,-1));LinearLayout body=column();pad(body,16);scroll.addView(body);return body;}
    void drawExplore(){LinearLayout body=page();body.setFocusableInTouchMode(true);body.addView(text("APPA   /   RESEARCH",12,AQUA));body.addView(title("Explore",32));
        query=field("Search articles or research papers",q,360);query.setImeOptions(EditorInfo.IME_ACTION_SEARCH);query.setOnEditorActionListener((v,id,e)->{if(id==EditorInfo.IME_ACTION_SEARCH){search();return true;}return false;});body.addView(query);
        LinearLayout search=row();provider=spin(new String[]{"Wikipedia","Research · Crossref"},journals?1:0,"Search catalogue");flex(search,provider);
        searchButton=button(busy?"Stop":"Search",()->{if(busy){stop();message="Stopped.";refreshResults();}else search();});searchButton.setEnabled(protection!=null);search.addView(searchButton);body.addView(search);
        ruleButton=button("Source choices · up to "+limit,()->{showRules=!showRules;choicePanel.setVisibility(showRules?View.VISIBLE:View.GONE);ruleButton.setText("Source choices · up to "+limit);});body.addView(ruleButton);
        choicePanel=column();card(choicePanel);body.addView(choicePanel); choicePanel.addView(text("Automatically select up to",14,MUTED));
        String[] counts=new String[12];for(int i=0;i<12;i++)counts[i]=String.valueOf(i+1);count=spin(counts,limit-1,"Number of sources");choicePanel.addView(count);
        match=spin(new String[]{"Any included topic","Every included topic"},all?1:0,"Topic matching");choicePanel.addView(match);
        includes=field("Include topics, separated by commas",include,360);excludes=field("Exclude topics, separated by commas",exclude,360);choicePanel.addView(includes);choicePanel.addView(excludes);
        choicePanel.addView(text("Matches titles, snippets and site names locally. Exclusions take priority. Search to use these choices, or apply them to current results.",13,MUTED));
        LinearLayout act=row();act.addView(button("Apply",()->{stop();saveRules();automatic();message=rows.isEmpty()?"Choices saved.":"Choices applied. Review the picks below.";refreshResults();}));act.addView(button("Reset",()->{stop();count.setSelection(2);match.setSelection(0);includes.setText("");excludes.setText("");saveRules();automatic();message="Default choices restored.";refreshResults();}));choicePanel.addView(act);choicePanel.setVisibility(showRules?View.VISIBLE:View.GONE);
        banner=text(protection==null?"Preparing protection…":message,14,MUTED);banner.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);body.addView(banner);results=column();body.addView(results);refreshResults();
    }
    void saveRules(){include=includes.getText().toString().trim();exclude=excludes.getText().toString().trim();all=match.getSelectedItemPosition()==1;limit=count.getSelectedItemPosition()+1;
        pref.edit().putString("include",include).putString("exclude",exclude).putBoolean("all",all).putInt("count",limit).apply();ruleButton.setText("Source choices · up to "+limit);}
    void automatic(){picks.clear();answers.clear();for(Explore.Row r:ChoiceRules.select(rows,limit,include,exclude,all))picks.add(r.url);}
    void stop(){generation++;if(client!=null)client.cancel();busy=false;client=null;if(searchButton!=null)searchButton.setText("Search");}
    void search(){if(protection==null)return;q=query.getText().toString().trim();if(q.isEmpty()){query.requestFocus();return;}hideKeyboard();stop();saveRules();journals=provider.getSelectedItemPosition()==1;
        pref.edit().putBoolean("journals",journals).apply();final boolean catalogue=journals;final String term=q;final long id=generation;final Explore c=new Explore(protection);client=c;busy=true;rows.clear();picks.clear();answers.clear();message="Searching "+(catalogue?"Crossref":"Wikipedia")+"…";refreshResults();
        jobs.execute(()->{try{List<Explore.Row> found=c.search(term,catalogue);runOnUiThread(()->{if(isDestroyed()||generation!=id)return;busy=false;rows=found;automatic();if(picks.isEmpty()){message=rows.isEmpty()?"No results. Try another query.":"No matching sources. Adjust choices or select pages below.";refreshResults();}else readSelected();});}catch(Exception e){error(id,e,false);}});}
    void error(long id,Exception e,boolean reading){runOnUiThread(()->{if(isDestroyed()||generation!=id)return;busy=false;message=(reading?"Selected sources could not be read. ":"Search did not finish. ")+(e instanceof java.io.IOException&&e.getMessage()!=null&&e.getMessage().startsWith("Catalogue")?e.getMessage():"Check the connection or try the other catalogue.");refreshResults();});}
    void readSelected(){
        if(protection==null||picks.isEmpty())return;stop();final long id=generation;final Explore c=new Explore(protection);client=c;final List<Explore.Row> selected=new ArrayList<>();for(Explore.Row r:rows)if(picks.contains(r.url))selected.add(r);
        answers.clear();busy=true;message="Reading "+selected.size()+" selected sources…";refreshResults();
        jobs.execute(()->{try{Map<String,String> docs=c.read(selected);runOnUiThread(()->{if(isDestroyed()||generation!=id)return;busy=false;answers=docs;message=docs.size()+" source excerpts ready"+(docs.size()<selected.size()?" · "+(selected.size()-docs.size())+" unavailable":"")+".";
         refreshResults();});}catch(Exception e){error(id,e,true);}});}
    void refreshResults(){
        if(!screen.equals("Explore")||results==null)return;banner.setText(protection==null?"Preparing protection…":message);results.removeAllViews();searchButton.setText(busy?"Stop":"Search");
        if(rows.isEmpty()){if(!busy){gap(results,18);results.addView(text("Search Wikipedia articles or published research abstracts. Choose up to twelve sources for linked excerpts.",16,MUTED));}return;}
        results.addView(title("Your sources",22));results.addView(text(rows.size()+" results · "+picks.size()+" of 12 selected",14,AQUA));
        Button read=button("Answer from selected sources",this::readSelected);read.setEnabled(!busy&&!picks.isEmpty());results.addView(read);
        for(Explore.Row r:rows){LinearLayout item=column();card(item);CheckBox pick=new CheckBox(this);pick.setText(r.title);pick.setTextColor(INK);pick.setChecked(picks.contains(r.url));item.addView(pick);
          pick.setOnCheckedChangeListener((v,checked)->{if(checked&&picks.size()>=12){toast("Choose up to 12 sources.");v.setOnCheckedChangeListener(null);v.setChecked(false);refreshResults();return;}stop();if(checked)picks.add(r.url);else picks.remove(r.url);answers.clear();message="Selection changed. Request an answer to read these sources.";refreshResults();});
          String excerpt=answers.get(r.url);item.addView(text(r.host+(excerpt!=null?" · "+(r.page>0?"Article excerpt":"Publisher abstract"):" · Search result"),12,AQUA));item.addView(text(excerpt!=null?excerpt:r.snippet,15,INK));
          LinearLayout actions=row();actions.addView(button("Open",()->browse(r.url)));actions.addView(button(excerpt!=null?"Save excerpt":"Bookmark",()->save(r.title,r.url,excerpt==null?"":excerpt)));item.addView(actions);results.addView(item);gap(results,8);}
    }
    boolean prepareWeb(){
        if(live!=null)return true;
        if(protection==null||WebView.getCurrentWebViewPackage()==null)return false;
        WebView.setWebContentsDebuggingEnabled(false);
        live=new SafeWeb(this,protection);
        return true;
    }
    void browse(String url){if(protection==null){toast("Protection is still starting.");return;}open("Web");if(live!=null)live.go(url);}
    void save(String name,String url,String passage){
        if(url==null||!url.startsWith("https://")||url.length()>3000){toast("This address cannot be saved.");return;}
        try{for(int i=0;i<library.length();i++){JSONObject r=library.getJSONObject(i);if(r.optString("url").equals(url)&&r.optString("passage").equals(passage)){toast("Already in Saved.");return;}}
            if(library.length()>=160){toast("Saved is full. Export and remove an item first.");return;}
            JSONObject it=new JSONObject().put("id",UUID.randomUUID().toString()).put("title",Explore.clip(name,240)).put("url",url).put("passage",Explore.clip(passage,8000)).put("note","").put("time",System.currentTimeMillis());
            library.put(it);storeLibrary();toast("Saved on this device.");
        }catch(Exception e){toast("Could not save this item.");}}
    void storeLibrary(){pref.edit().putString("library",library.toString()).apply();}
    void drawSaved(){LinearLayout body=page();body.addView(text("APPA   /   LIBRARY",12,AQUA));body.addView(title("Saved sources",32));
        if(library.length()==0){body.addView(text("Save an excerpt from Explore or select text on a page in Web. Choose two saved passages to compare them.",16,MUTED));return;}
        body.addView(button("Export as text",()->export(false)));
        if(comparisons.size()==2)body.addView(button("Compare two passages",this::compare));
        for(int i=library.length()-1;i>=0;i--){final int index=i;JSONObject x=library.optJSONObject(i);if(x==null)continue;String id=x.optString("id");LinearLayout box=column();card(box);box.addView(title(x.optString("title"),18));box.addView(text(x.optString("url"),13,AQUA));box.addView(text(new java.util.Date(x.optLong("time")).toString(),12,MUTED));String p=x.optString("passage");if(!p.isEmpty())box.addView(text(p,15,INK));if(!x.optString("note").isEmpty())box.addView(text("Note · "+x.optString("note"),14,MUTED));
            LinearLayout a=row();a.addView(button("Open",()->browse(x.optString("url"))));a.addView(button("Note",()->note(x)));a.addView(button("Remove",()->new AlertDialog.Builder(this).setMessage("Remove this saved item?").setNegativeButton("Cancel",null).setPositiveButton("Remove",(d,w)->{library.remove(index);comparisons.remove(id);storeLibrary();draw();}).show()));box.addView(a);
            if(!p.isEmpty()){CheckBox cb=new CheckBox(this);cb.setText("Compare");cb.setChecked(comparisons.contains(id));cb.setOnCheckedChangeListener((v,on)->{if(on&&comparisons.size()>=2){toast("Choose two passages.");cb.setChecked(false);return;}if(on)comparisons.add(id);else comparisons.remove(id);draw();});box.addView(cb);}body.addView(box);gap(body,8);}
    }
    void note(JSONObject x){EditText input=field("Your note",x.optString("note"),2000);input.setSingleLine(false);new AlertDialog.Builder(this).setTitle("Edit note").setView(input).setPositiveButton("Save",(d,w)->{try{x.put("note",input.getText().toString());storeLibrary();draw();}catch(Exception e){toast("Could not save note.");}}).setNegativeButton("Cancel",null).show();}
    String exportText(boolean pair){StringBuilder b=new StringBuilder();for(int i=0;i<library.length();i++){JSONObject o=library.optJSONObject(i);if(o==null||(pair&&!comparisons.contains(o.optString("id"))))continue;b.append(o.optString("title")).append("\n").append(o.optString("url")).append("\n").append(new java.util.Date(o.optLong("time"))).append("\n").append(o.optString("passage")).append("\n").append(o.optString("note")).append("\n\n");}return b.toString();}
    void compare(){TextView t=text(exportText(true),16,INK);pad(t,16);t.setTextIsSelectable(true);ScrollView sc=new ScrollView(this);sc.addView(t);new AlertDialog.Builder(this).setTitle("Compare passages").setView(sc).setNegativeButton("Done",null).setPositiveButton("Export",(d,w)->export(true)).show();}
    void export(boolean pair){pendingExport=exportText(pair);Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"Appa passages.txt");try{startActivityForResult(i,454);}catch(ActivityNotFoundException e){pendingExport=null;toast("No document picker available.");}}
    @Override protected void onActivityResult(int request,int code,Intent data){super.onActivityResult(request,code,data);if(request!=454)return;String body=pendingExport;pendingExport=null;if(code!=RESULT_OK||data==null||body==null)return;Uri dest=data.getData();if(dest==null||!"content".equals(dest.getScheme())){toast("Choose a document destination.");return;}jobs.execute(()->{try(OutputStream out=getContentResolver().openOutputStream(dest,"wt")){if(out==null)throw new IOException();out.write(body.getBytes(java.nio.charset.StandardCharsets.UTF_8));runOnUiThread(()->toast("Text exported."));}catch(Exception e){runOnUiThread(()->toast("Could not export this document."));}});}
    void about(){android.content.pm.PackageInfo engine=WebView.getCurrentWebViewPackage();String details="Appa Alpha 1 · Android\nRiely Dionne and the JIMNET team\n\nWeb engine: "+(engine==null?"Unavailable":engine.packageName+" "+engine.versionName)+"\n\n"+(protection==null?"Preparing local rules.":protection.status())+"\n\nExplore sends only submitted searches to your selected catalogue. Choices, saved passages and notes stay in the app. No model or analytics service. Live pages can set first-party cookies. Web protections and engine updates depend partly on your Android WebView provider. Website downloads and site permission grants are unavailable in this build.";
        new AlertDialog.Builder(this).setTitle("Protection and app details").setMessage(details).setPositiveButton("Done",null).setNeutralButton("Clear browsing data",(d,w)->confirmClear()).show();}
    void confirmClear(){new AlertDialog.Builder(this).setTitle("Clear web data and close tabs?").setMessage("Clears website cookies, cache and site storage. Saved passages and source choices stay.").setNegativeButton("Cancel",null).setPositiveButton("Clear",(d,w)->{
        if(!prepareWeb()){toast("Browsing data could not be cleared. Check web protection and the Android WebView provider.");return;}
        live.clear();live=null;open("Explore");toast("Browsing data cleared.");}).show();}
    @Override public void onBackPressed(){if(screen.equals("Web")&&live!=null&&live.back())return;if(!screen.equals("Explore")){open("Explore");return;}super.onBackPressed();}
    @Override public void onPause(){if(live!=null)live.pause();super.onPause();}@Override public void onResume(){super.onResume();if(live!=null&&screen.equals("Web"))live.resume();}
    @Override public void onDestroy(){stop();jobs.shutdownNow();if(live!=null)live.destroy();super.onDestroy();}
}
