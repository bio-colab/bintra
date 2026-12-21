"""Render the independently decoded surface as a local, offline test aid."""
import json


def render(root, base, target):
    model = {"rpm": base["x"], "load": base["y"], "a": base["cells"], "b": target["cells"]}
    page = """<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BINTRA | مختبر الخرائط</title>
<style>
*{box-sizing:border-box}body{background:#091824;color:#e6f1f3;font:16px/1.6 Tahoma,Arial;margin:0}
main{max-width:1150px;margin:auto;padding:3vw}small{color:#68d5bd;letter-spacing:2px}
h1{font-size:clamp(22px,3vw,34px);margin:.2em 0}p{color:#b6cbd4;margin:.5em 0}
nav{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0}button{font:inherit;background:#153346;
color:white;border:1px solid #446071;padding:6px 16px;border-radius:7px;cursor:pointer}
button[aria-pressed=true]{background:#87e4d1;color:#051a26}section{overflow:auto}
table{width:100%;min-width:810px;direction:ltr;border-spacing:2px;table-layout:fixed}
th{font:12px Consolas,monospace;color:#c4d5df}td{text-align:center;border-radius:3px;
font:13px/2.3 Consolas,monospace;color:#fff;cursor:crosshair}td:focus,td:hover{outline:2px solid #fff}
.changed{box-shadow:inset 0 0 0 2px #ffe8a4}output{display:block;background:#102c40;
border-radius:6px;padding:10px 14px;color:#ffedbc}b{color:white}
</style><main><small>BINTRA / BINARY LAB</small><h1>خريطة اختبار اصطناعية 16 × 16</h1>
<p>الأعمدة تمثّل سرعة الدوران والصفوف تمثّل الحمل. قيم الخلايا تعليمية بلا وحدة، ولا تصلح لمعايرة محرك.</p>
<nav><button>الأصل</button><button>النسخة المعدّلة</button><button>الفروق فقط</button></nav>
<output id="read" aria-live="polite"></output><section><table id="grid"></table></section>
<p>في الأصل والنسخة المعدّلة يتدرج اللون من الأزرق الداكن للقيم المنخفضة إلى الأخضر للقيم الأعلى.
في الفروق يبيّن الأخضر الزيادة والبرتقالي النقصان. الحدود الصفراء تحدد الخلايا المتغيّرة.</p>
<p>فكّ المحلّل المرجعي المستقل هذه الخريطة من الملفين. تبدأ القيم عند البايت 3440 بترتيب
<b dir="ltr">uint16 LE</b>. تحرّك فوق أي خلية أو حدّدها لمعاينة التغيّر.</p></main>
<script>
const m=MODEL,grid=document.querySelector("#grid"),read=document.querySelector("#read");
const buttons=[...document.querySelectorAll("button")];
function show(k){
 buttons.forEach((b,i)=>b.setAttribute("aria-pressed",String(i===k)));
 grid.replaceChildren();
 const head=grid.insertRow();
 for(const s of ["% / RPM",...m.rpm])head.appendChild(document.createElement("th")).textContent=s;
 const low=Math.min(...m.a,...m.b),hi=Math.max(...m.a,...m.b);
 m.load.forEach((load,j)=>{
  let row=grid.insertRow();row.appendChild(document.createElement("th")).textContent=load+"%";
  m.rpm.forEach((rpm,i)=>{
   const n=j*16+i,a=m.a[n],b=m.b[n],d=b-a,v=[a,b,d][k],t=(v-low)/(hi-low);
   const cell=row.insertCell();cell.tabIndex=0;cell.textContent=k===2?(d>0?"+"+d:d||"·"):v;
   cell.style.background=k===2?(d>0?"#087559":d<0?"#ad4626":"#153043"):
    "hsl("+(219-t*59)+" 62% "+(22+13*t)+"%)";
   if(d)cell.className="changed";
   const label="الدوران "+rpm+"  |  الحمل "+load+"%  |  الأصل "+a+"  |  المعدّل "+b+
    "  |  الفرق "+(d>0?"+":"")+d+"  |  البايت "+(3440+2*n);
   cell.setAttribute("aria-label",label);cell.onmouseenter=cell.onclick=cell.onfocus=()=>read.textContent=label;
  });
 });
 read.textContent="ثلاث خلايا تغيّرت من أصل 256. اختر خلية لعرض قيمتها.";
}
buttons.forEach((b,i)=>b.onclick=()=>show(i));show(2);
</script></html>"""
    (root/"map.html").write_text(page.replace("MODEL", json.dumps(model)), encoding="utf8")
