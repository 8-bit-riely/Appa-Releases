package dev.jimnet.appa;

import android.content.Context;
import android.icu.text.IDNA;
import android.util.AtomicFile;
import java.io.*;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Only hashes and upstream dates are cached. No page-by-page lookups here. */
public final class Protection {
    private static final IDNA IDN=IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_ASCII|
        IDNA.CHECK_BIDI|IDNA.CHECK_CONTEXTJ|IDNA.USE_STD3_RULES);
    static String ascii(String name){
        IDNA.Info info=new IDNA.Info();
        String s=IDN.nameToASCII(name,new StringBuilder(),info).toString();
        if(info.hasErrors())throw new IllegalArgumentException();
        return s;
    }
    private static volatile Rules[] lists;
    private static final boolean[] delayed=new boolean[3];
    private static final long[] next=new long[3];
    public Protection(Context context)throws IOException{
        synchronized(Protection.class){
            if(lists!=null)return;
            Context app=context.getApplicationContext();
            Rules[] initial=new Rules[4];
            AtomicFile[] files=new AtomicFile[3];
            for(int i=0;i<4;i++){
                String name=Rules.NAMES[i]+".bin";
                try(InputStream in=app.getAssets().open("rules/"+name)){initial[i]=Rules.load(i,in);}
                if(i==3)break;
                files[i]=new AtomicFile(new File(app.getNoBackupFilesDir(),"rules-"+name));
                try(InputStream in=files[i].openRead()){
                    Rules newer=Rules.load(i,in);
                    if(newer.stamp>initial[i].stamp&&newer.fresh(Rules.now()))initial[i]=newer;
                }catch(IOException ignored){/* Keep bundled generation and ordinary expiry. */}
            }
            Set<String> shared=new HashSet<>();
            try(InputStream in=app.getAssets().open("rules/shared.txt")){
                Collections.addAll(shared,new String(Rules.read(in,65536),StandardCharsets.US_ASCII).trim().split("\\s+"));
            }
            Feeds feeds=new Feeds(Protection::ascii,shared);
            lists=initial;
            ScheduledExecutorService worker=Executors.newSingleThreadScheduledExecutor(r->{
                Thread t=new Thread(r,"Appa list refresh");t.setDaemon(true);return t;
            });
            worker.scheduleWithFixedDelay(()->{
                for(int i=0;i<3;i++){
                    long now=Rules.now(),interval=i==0?Rules.DAY:21600;
                    Rules old=lists[i];
                    if(now<next[i]||(old.fresh(now)&&now-old.stamp<interval))continue;
                    try{
                        Rules newer=feeds.fetch(i);
                        old.accept(newer,Rules.now());
                        FileOutputStream out=files[i].startWrite();
                        try{newer.save(out);files[i].finishWrite(out);}
                        catch(IOException|RuntimeException e){files[i].failWrite(out);throw e;}
                        Rules[] copy=lists.clone();copy[i]=newer;lists=copy;
                        next[i]=Math.max(now+3600,Math.min(now+interval,newer.stamp+interval));
                        synchronized(delayed){delayed[i]=false;}
                    }catch(Exception unavailable){
                        next[i]=now+(old.fresh(now)?3600:300);
                        synchronized(delayed){delayed[i]=true;}
                    }
                }
            },0,1,TimeUnit.MINUTES);
        }
    }
    public String reason(String url){
        try{return Rules.reason(new Rules.Address(url,Protection::ascii),lists,Rules.now());}
        catch(IllegalArgumentException e){return "Enter a public HTTPS website address.";}
    }
    public boolean allows(String url){return reason(url)==null;}
    static boolean publicAddress(InetAddress a){
        if(a==null||a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isSiteLocalAddress()||
           a.isLinkLocalAddress()||a.isMulticastAddress())return false;
        byte[] bytes=a.getAddress();
        int x=bytes[0]&255,y=bytes[1]&255,z=bytes[2]&255;
        if(bytes.length==4)return x!=0&&x<224&&!(x==100&&y>=64&&y<128)&&
            !(x==192&&y==0&&(z==0||z==2))&&!(x==198&&(y==18||y==19||y==51&&z==100))&&
            !(x==203&&y==0&&z==113);
        return bytes.length==16&&(x&224)==32&&!(x==32&&y==1&&z==13&&(bytes[3]&255)==184);
    }
    public boolean allowsAddress(InetAddress ip){
        if(!publicAddress(ip))return false;
        Rules peers=lists[2];
        return !peers.fresh(Rules.now())||!peers.contains(Rules.hash(ip.getAddress()));
    }
    public String status(){
        String[] labels={"Phishing pages","Reported hosts","Reported IP addresses"};
        StringBuilder s=new StringBuilder();
        Rules[] current=lists;long now=Rules.now();
        synchronized(delayed){
            for(int i=0;i<3;i++){
                Rules r=current[i];
                s.append(labels[i]).append(r.fresh(now)?" available":" unavailable")
                 .append(" · ").append(java.time.Instant.ofEpochSecond(r.stamp).toString().substring(0,10));
                if(delayed[i])s.append(" · refresh delayed");
                s.append('\n');
            }
        }
        return s.append("Fixed ad list · ").append(current[3].keys.length/32)
          .append(" hosts\nList refreshes use PhishTank and GitHub. Expired page data pauses checked pages. ")
          .append("Other expired lists stop matching. Appa checks resolver answers before native reads and visible WebView request callbacks. Android controls the final network connection.").toString();
    }
}
