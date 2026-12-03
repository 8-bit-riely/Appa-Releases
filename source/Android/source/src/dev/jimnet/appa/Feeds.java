package dev.jimnet.appa;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.function.UnaryOperator;
import java.util.zip.GZIPInputStream;
import javax.net.ssl.HttpsURLConnection;
import org.json.*;
import static dev.jimnet.appa.Rules.check;

/** Fixed data providers only. Never include a visited address in these requests. */
final class Feeds {
    private final UnaryOperator<String> ascii;
    private final Set<String> shared;
    private long pauseGit;
    Feeds(UnaryOperator<String> ascii,Set<String> shared){this.ascii=ascii;this.shared=shared;}
    private static final String PAGES="https://data.phishtank.com/data/online-valid.csv.gz";
    private static final String REPORT="dns/content_active.txt", HOST_REPO="phishdestroy/destroylist";
    private static final int MB=1024*1024;

    private static final class Response {
        final long stamp;
        final byte[] data;
        Response(long s,byte[] d){stamp=s;data=d;}
    }
    private Response get(String address,int max)throws IOException{
        boolean git=address.startsWith("https://api.github.com/");
        if(git)check(Rules.now()>=pauseGit);
        long deadline=System.nanoTime()+30000000000L;
        for(int hop=0;hop<2;hop++){
            HttpsURLConnection c=(HttpsURLConnection)new URL(address).openConnection();
            try{
                c.setInstanceFollowRedirects(false);c.setUseCaches(false);
                c.setConnectTimeout(8000);c.setReadTimeout(8000);
                c.setRequestProperty("User-Agent","Appa-Protection/0.5 (JIMNET)");
                c.setRequestProperty("Accept-Encoding","identity");
                int code=c.getResponseCode();
                if(hop==0 && address.equals(PAGES) && (code==301||code==302||code==303||code==307||code==308)){
                    String to=c.getHeaderField("Location");check(to!=null&&to.length()<2200);
                    URI u=URI.create(to);
                    check("https".equals(u.getScheme())&&"cdn.phishtank.com".equals(u.getRawAuthority())
                        &&"/datadumps/verified_online.csv.gz".equals(u.getRawPath())&&u.getRawFragment()==null);
                    address=to;continue;
                }
                if(git&&(code==403||code==429)){
                    long now=Rules.now(),until=now+3600;
                    String reset=c.getHeaderField("X-RateLimit-Reset");
                    if(reset!=null&&reset.matches("[0-9]{1,11}"))until=Math.max(until,Long.parseLong(reset)+5);
                    String delay=c.getHeaderField("Retry-After");
                    if(delay!=null&&delay.matches("[0-9]{1,9}"))until=Math.max(until,now+Long.parseLong(delay));
                    pauseGit=Math.min(now+Rules.DAY,until);
                }
                check(code==200);
                String encoding=c.getContentEncoding();
                check(encoding==null||"identity".equalsIgnoreCase(encoding));
                long stamp=c.getLastModified()/1000;
                try(InputStream in=c.getInputStream()){
                    ByteArrayOutputStream b=new ByteArrayOutputStream();
                    byte[] buf=new byte[16384];int n;
                    while((n=in.read(buf))!=-1){
                        check(System.nanoTime()<deadline && b.size()+n<=max);
                        b.write(buf,0,n);
                    }
                    return new Response(stamp,b.toByteArray());
                }
            }finally{c.disconnect();}
        }
        throw new IOException("Unexpected feed redirect");
    }
    private static String text(byte[] data)throws IOException{
        return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString();
    }
    private JSONObject revision(String repo,String path,String head)throws Exception{
        String query=(path==null?"":"path="+path+"&")+(head==null?"":"sha="+head+"&")+"per_page=1";
        JSONArray a=new JSONArray(text(get("https://api.github.com/repos/"+repo+"/commits?"+query,65536).data));
        check(a.length()==1);
        JSONObject row=a.getJSONObject(0);
        check(row.getString("sha").matches("[a-f0-9]{40}"));
        return row;
    }
    private long stamp(JSONObject row)throws Exception{
        return Instant.parse(row.getJSONObject("commit").getJSONObject("committer").getString("date")).getEpochSecond();
    }
    private String file(String repo,String rev,String path,int max)throws IOException{
        return text(get("https://raw.githubusercontent.com/"+repo+"/"+rev+"/"+path,max).data);
    }
    Rules fetch(int type)throws Exception{
        if(type==0){
            Response r=get(PAGES,8*MB);
            check(r.stamp<=Rules.now()&&Rules.now()-r.stamp<=Rules.DAY);
            try(InputStream gz=new GZIPInputStream(new ByteArrayInputStream(r.data))){
                return PageCsv.parse(gz,r.stamp,ascii);
            }
        }
        if(type==1){
            String head=revision(HOST_REPO,null,null).getString("sha");
            long t=stamp(revision(HOST_REPO,REPORT,head));
            JSONArray a=new JSONArray(file(HOST_REPO,head,"allow/allowlist.json",3*MB));
            check(a.length()>=100&&a.length()<=Rules.LIMIT[1]);
            Set<String> exempt=new HashSet<>(shared),suffixes=new HashSet<>();
            for(int i=0;i<a.length();i++){
                check(a.get(i) instanceof String);
                String s=a.getString(i);
                if(s.startsWith(".")){
                    check(Rules.DOMAIN.matcher("x"+s).matches());suffixes.add(s.substring(1));
                }else{check(Rules.DOMAIN.matcher(s).matches());exempt.add(s);}
            }
            Rules.Builder b=new Rules.Builder(1);
            BufferedReader reader=new BufferedReader(new StringReader(file(HOST_REPO,head,REPORT,6*MB)));
            int count=0;
            outer:for(String s;(s=reader.readLine())!=null;){
                check(++count<=Rules.LIMIT[1]&&Rules.DOMAIN.matcher(s).matches());
                if(exempt.contains(s))continue;
                for(String part=s;;){
                    if(suffixes.contains(part))continue outer;
                    int dot=part.indexOf('.');if(dot<0)break;part=part.substring(dot+1);
                }
                b.add(Rules.key(s));
            }
            return b.finish(t);
        }
        check(type==2);
        String repo="ShadowWhisperer/IPs",path="Lists/Threats";
        JSONObject rev=revision(repo,path,null);
        BufferedReader reader=new BufferedReader(new StringReader(file(repo,rev.getString("sha"),path,6*MB)));
        Rules.Builder b=new Rules.Builder(2);
        for(String s;(s=reader.readLine())!=null;){
            s=s.trim();if(s.isEmpty()||s.startsWith("#"))continue;
            // Only numeric literals may reach the address parser. Never resolve a feed string.
            check(s.length()<=45&&(s.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")||s.indexOf(':')>=0&&s.matches("[0-9a-fA-F:.]+")));
            if(s.indexOf(':')<0)for(String octet:s.split("\\."))check(Integer.parseInt(octet)<=255);
            InetAddress ip=android.system.Os.inet_pton(s.indexOf(':')<0?
                android.system.OsConstants.AF_INET:android.system.OsConstants.AF_INET6,s);
            check(ip!=null&&Protection.publicAddress(ip));
            b.add(Rules.hash(ip.getAddress()));
        }
        return b.finish(stamp(rev));
    }
}
