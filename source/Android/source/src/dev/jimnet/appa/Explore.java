package dev.jimnet.appa;
import android.net.Uri;
import android.text.Html;
import org.json.*;
import java.io.*;
import java.net.*;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/** Read-only native clients for fixed-origin public catalogues. No cookies, model keys or arbitrary page fetching. */
final class Explore {
    static final class Row implements ChoiceRules.Fields {
        final long page; final String title,snippet,url,host,abstractText;
        Row(long p,String t,String s,String u,String h,String a){page=p;title=t;snippet=s;url=u;host=h;abstractText=a;}
        public String title(){return title;}public String snippet(){return snippet;}public String host(){return host;}
    }
    final Protection protection;
    private final AtomicReference<HttpsURLConnection> current=new AtomicReference<>();
    private volatile boolean stopped=false;
    Explore(Protection p){protection=p;}
    void cancel(){stopped=true;HttpsURLConnection c=current.getAndSet(null);if(c!=null)c.disconnect();}
    void check() throws IOException {if(stopped||Thread.currentThread().isInterrupted())throw new IOException("Stopped");}
    JSONObject get(String host,String path) throws Exception {
        check(); if(!host.equals("en.wikipedia.org")&&!host.equals("api.crossref.org"))throw new IOException("Unapproved catalogue.");
        URL url=new URL("https",host,-1,path);
        for(InetAddress peer:InetAddress.getAllByName(host))if(!protection.allowsAddress(peer))throw new IOException("Catalogue address could not be verified.");
        HttpsURLConnection c=(HttpsURLConnection)url.openConnection(Proxy.NO_PROXY);current.set(c);
        try{
            check();c.setConnectTimeout(9000);c.setReadTimeout(10000);c.setInstanceFollowRedirects(false);c.setUseCaches(false);c.setRequestProperty("Accept","application/json");c.setRequestProperty("Accept-Encoding","identity");
            c.setRequestProperty("User-Agent","Appa-Alpha/0.5 (Android research browser; JIMNET)");
            int status=c.getResponseCode();
            if(status==429)throw new IOException("The catalogue is busy. Wait before retrying.");
            if(status!=200)throw new IOException("Catalogue unavailable (HTTP "+status+").");
            if(c.getContentLengthLong()>2500000)throw new IOException("Catalogue response too large.");
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            long deadline=android.os.SystemClock.elapsedRealtime()+16000;
            try(InputStream in=c.getInputStream()){byte[] buf=new byte[8192];int n;while((n=in.read(buf))!=-1){check();if(out.size()+n>2500000||android.os.SystemClock.elapsedRealtime()>deadline)throw new IOException("Catalogue response exceeded its limit.");out.write(buf,0,n);}}
            JSONObject json=new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));
            if(json.has("error"))throw new IOException("The catalogue could not process this search.");
            return json;
        }finally{current.compareAndSet(c,null);c.disconnect();}
    }
    static String clip(String s,int n){if(s==null)return "";s=s.replaceAll("[\\p{Cc}&&[^\\n\\t]]","").trim();return s.length()>n?s.substring(0,n):s;}
    static String plain(String s,int limit){return clip(Html.fromHtml(clip(s,24000),Html.FROM_HTML_MODE_COMPACT).toString(),limit);}
    List<Row> search(String q,boolean journals) throws Exception {
        List<Row> rows=new ArrayList<>();Set<String> seen=new HashSet<>();
        if(!journals){
            JSONObject j=get("en.wikipedia.org","/w/api.php?action=query&format=json&utf8=1&list=search&srlimit=24&srsearch="+Uri.encode(q));
            JSONArray items=j.getJSONObject("query").getJSONArray("search");
            for(int i=0;i<Math.min(24,items.length());i++){
                JSONObject item=items.getJSONObject(i);long id=item.optLong("pageid",-1);if(id<=0)continue;String url="https://en.wikipedia.org/?curid="+id;
                if(seen.add(url))rows.add(new Row(id,clip(item.optString("title"),240),plain(item.optString("snippet"),480),url,"en.wikipedia.org",""));
            }
        }else{
            JSONObject j=get("api.crossref.org","/works?rows=24&filter=has-abstract:true&select=DOI,title,abstract&query.bibliographic="+Uri.encode(q));
            JSONArray items=j.getJSONObject("message").getJSONArray("items");
            for(int i=0;i<Math.min(24,items.length());i++){
                JSONObject item=items.getJSONObject(i);JSONArray titles=item.optJSONArray("title");String doi=item.optString("DOI","");
                if(titles==null||titles.length()==0||doi.length()>450||!doi.matches("10\\.[0-9]{4,9}/[^\\s\\p{Cc}]+"))continue;
                String url="https://doi.org/"+Uri.encode(doi,"/");String ab=plain(item.optString("abstract"),2400);
                if(!ab.isEmpty()&&seen.add(url))rows.add(new Row(0,plain(titles.optString(0),240),clip(ab,440),url,"doi.org",ab));
            }
        }
        return rows;
    }
    Map<String,String> read(List<Row> chosen) throws Exception {
        if(chosen.isEmpty()||chosen.size()>12)throw new IOException("Choose 1–12 sources.");
        Map<String,String> out=new LinkedHashMap<>();StringBuilder ids=new StringBuilder();
        int budget=Math.min(1800,12000/chosen.size());
        for(Row row:chosen)if(row.page>0){if(ids.length()>0)ids.append("%7C");ids.append(row.page);}else if(!row.abstractText.isEmpty())out.put(row.url,clip(row.abstractText,budget));
        if(ids.length()>0){
            JSONObject pages=get("en.wikipedia.org","/w/api.php?action=query&format=json&prop=extracts&explaintext=1&exintro=1&exlimit=12&exchars=1200&pageids="+ids).getJSONObject("query").getJSONObject("pages");
            for(Row row:chosen){JSONObject p=pages.optJSONObject(String.valueOf(row.page));if(p==null||p.optLong("pageid")!=row.page)continue;String text=clip(p.optString("extract"),budget);if(!text.isEmpty())out.put(row.url,text);}
        }
        return out;
    }
}
