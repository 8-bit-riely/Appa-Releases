package dev.jimnet.appa;
import java.util.*;
public final class ChoiceRulesTest {
  static class R implements ChoiceRules.Fields{
    String t,s,h;R(String t,String s,String h){this.t=t;this.s=s;this.h=h;}public String title(){return t;}public String snippet(){return s;}public String host(){return h;}
  }
  static void require(boolean b,String hint){if(!b)throw new AssertionError(hint);}
  public static void main(String[] ignored){
    List<R> rows=new ArrayList<>();R one=new R("Solar eclipse","A field guide","astro.example"),two=new R("Solar corona","Eclipse photography","observatory.example"),excluded=new R("Eclipse photography","Merchandise","shop.example");
    Collections.addAll(rows,one,two,excluded);for(int n=0;n<21;n++)rows.add(new R("prefixes photosynthesis","Research summary "+n,"other.example"));
    require(ChoiceRules.select(rows,3,"","",false).size()==3,"three");
    require(ChoiceRules.select(rows,12,"","",false).size()==12,"twelve");
    require(ChoiceRules.select(rows,500,"","",false).size()==12,"bounded");
    require(ChoiceRules.select(rows,6,"solar, eclipse photography","merchandise",false).equals(Arrays.asList(two,one)),"score and exclude");
    require(ChoiceRules.select(rows,6,"solar, eclipse photography","merchandise",true).equals(Arrays.asList(two)),"all");
    require(ChoiceRules.select(rows,6,"astrology","",false).isEmpty(),"no unrelated fill");
    require(ChoiceRules.select(rows,6,"photo","",false).isEmpty(),"word boundaries");
    require(ChoiceRules.select(rows,6,"observatory.example","",false).equals(Arrays.asList(two)),"host");
    require(ChoiceRules.select(rows,6,"ＥＣＬＩＰＳＥ","shop.example",false).equals(Arrays.asList(one,two)),"unicode");
    require(ChoiceRules.select(rows,6,"solar–corona","",false).equals(Arrays.asList(two)),"hyphen folding");
    require(ChoiceRules.select(rows,6,"[.*]","",false).isEmpty(),"literal tokens");
    System.out.println("11 local matching checks passed.");
  }
}
