package dev.jimnet.appa;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.*;

/** Local matching over discovery metadata. No URLs are fetched by this class. */
final class ChoiceRules {
    interface Fields {String title(); String snippet(); String host();}
    static String fold(String s) {return Normalizer.normalize(s,Normalizer.Form.NFKC).toLowerCase(Locale.ROOT).replace('\u2018','\'').replace('\u2019','\'').replaceAll("[\\p{Z}\\s\\p{Pd}]+"," ").trim();}
    static boolean boundary(int cp) {
        Character.UnicodeScript s=Character.UnicodeScript.of(cp);
        return (Character.isLetterOrDigit(cp) || Character.getType(cp)==Character.NON_SPACING_MARK) &&
            s!=Character.UnicodeScript.HAN && s!=Character.UnicodeScript.HIRAGANA && s!=Character.UnicodeScript.KATAKANA && s!=Character.UnicodeScript.THAI;
    }
    static List<Pattern> terms(String s){
        Set<String> unique=new LinkedHashSet<>();
        for(String t:s.split("[,，]")){t=fold(t); if(t.length()>1&& ((t.startsWith("\"")&&t.endsWith("\""))||(t.startsWith("“")&&t.endsWith("”"))))t=t.substring(1,t.length()-1).trim();if(!t.isEmpty())unique.add(t);}
        List<Pattern> out=new ArrayList<>();
        for(String t:unique)out.add(Pattern.compile((boundary(t.codePointAt(0))?"(?:^|[^\\p{L}\\p{M}\\p{N}])":"")+Pattern.quote(t)+(boundary(t.codePointBefore(t.length()))?"(?:$|[^\\p{L}\\p{M}\\p{N}])":"")));
        return out;
    }
    static boolean hit(Pattern p,String[] fields){for(String field:fields)if(p.matcher(field).find())return true;return false;}
    static <T extends Fields> List<T> select(List<T> rows,int limit,String include,String exclude,boolean all){
        List<Pattern> inc=terms(include),exc=terms(exclude);
        List<T> fits=new ArrayList<>(); Map<T,Integer> scores=new IdentityHashMap<>();
        for(T row:rows){String[] f={fold(row.title()),fold(row.snippet()),fold(row.host())}; boolean omit=false;for(Pattern e:exc)if(hit(e,f)){omit=true;break;}if(omit)continue;
            int n=0;for(Pattern i:inc)if(hit(i,f))n++;if(!inc.isEmpty()&&(all?n!=inc.size():n==0))continue;scores.put(row,n);fits.add(row);}
        Collections.sort(fits,(a,b)->scores.get(b)-scores.get(a));
        return new ArrayList<>(fits.subList(0,Math.min(Math.min(12,Math.max(1,limit)),fits.size())));
    }
}
