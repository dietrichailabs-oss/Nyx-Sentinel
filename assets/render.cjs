// Original vector artwork for Nyx Sentinel. Run with Node and @resvg/resvg-js 2.6.2.
const fs=require('node:fs'),path=require('node:path'),{Resvg}=require('@resvg/resvg-js');
const out=process.argv[2]||'.';
const put=(n,b)=>fs.writeFileSync(path.join(out,n),b);
const svg=(w,h,s)=>'<svg xmlns="http://www.w3.org/2000/svg" width="'+w+'" height="'+h+'" viewBox="0 0 '+w+' '+h+'">'+s+'</svg>';
const defs='<defs><linearGradient id="ice" x1="0" y1="0" x2="0.35" y2="1"><stop stop-color="#bfffee"/><stop offset="1" stop-color="#20d9b2"/></linearGradient><radialGradient id="light"><stop stop-color="#15575e"/><stop offset="1" stop-color="#081320"/></radialGradient></defs>';
const half='<path fill="url(#ice)" d="M22 39 113 76 128 99 128 142 95 101 45 84Z"/><path fill="#f3fffc" d="M42 101 60 108Q65 151 105 145L119 166Q71 186 48 142Z"/><path fill="#65ffcf" d="M70 111 103 126Q81 149 70 111Z"/><path fill="#2adab8" d="M62 179Q93 198 128 174V229Z"/>';
const owl='<g>'+half+'<g transform="translate(256 0) scale(-1 1)">'+half+'</g><path fill="#f4fffe" d="M110 139 128 119 146 139 128 173Z"/><path fill="#72f5d6" d="M105 54 128 30 151 54 128 70Z"/></g>';
const mark=svg(256,256,defs+'<rect width="256" height="256" rx="60" fill="#081724"/>'+owl);
put('sentinel_icon.svg',mark);
const raster=(s,w)=>new Resvg(s,{fitTo:{mode:'width',value:w},font:{loadSystemFonts:false}}).render().asPng();
const sizes=[16,24,32,48,64,128,256],data=sizes.map(w=>raster(mark,w));
put('sentinel_icon.png',data[data.length-1]);
let header=Buffer.alloc(6+16*sizes.length),pos=header.length;
header.writeUInt16LE(1,2);header.writeUInt16LE(sizes.length,4);
sizes.forEach((v,i)=>{let o=6+i*16;header[o]=header[o+1]=v%256;header.writeUInt16LE(1,o+4);header.writeUInt16LE(32,o+6);header.writeUInt32LE(data[i].length,o+8);header.writeUInt32LE(pos,o+12);pos+=data[i].length});
put('sentinel_icon.ico',Buffer.concat([header,...data]));
let rings='';
for(let i=0;i<5;i++)rings+='<circle r="'+(163+34*i)+'" stroke="#55cfcc" stroke-opacity="'+(.38-i*.065)+'" fill="none" stroke-dasharray="'+(i==2?'2 6':'none')+'"/>';
for(let i=0;i<60;i++)rings+='<path transform="rotate('+i*6+')" d="M0 -258v'+(i%5?5:13)+'" stroke="#50a6a6" opacity=".55"/>';
for(const [r,a,b,c] of [[163,211,74,'#5fffd7'],[197,32,101,'#60a9ff'],[265,145,129,'#46dfca'],[299,305,96,'#6da9fd'],[197,268,48,'#42dabc'],[265,68,38,'#62f9ed']]){
 rings+='<g transform="rotate('+a+')"><circle r="'+r+'" fill="none" stroke="'+c+'" stroke-width="2" stroke-dasharray="'+b+' 2000"/><circle cx="'+r+'" r="13" fill="'+c+'" opacity=".14"/><circle cx="'+r+'" r="4.5" fill="'+c+'"/></g>';
}
const orbit='<circle r="340" fill="url(#light)"/>'+rings+'<g transform="translate(-128 -128)">'+owl+'</g>';
put('orbit.svg',svg(680,680,defs+'<g transform="translate(340 340)">'+orbit+'</g>'));
const letters={N:'M0 80V0L55 80V0',Y:'M0 0L28 39 56 0M28 39V80',X:'M0 0L56 80M56 0L0 80',S:'M55 0H13Q0 0 0 13V27Q0 40 13 40H42Q55 40 55 53V67Q55 80 42 80H0',E:'M55 0H0V80H55M0 40H43',T:'M0 0H56M28 0V80',I:'M0 0V80',L:'M0 0V80H55'};
let title='',x=0;
for(const c of 'NYX SENTINEL'){if(c===' '){x+=30;continue}title+='<path transform="translate('+x+' 0)" stroke="'+(x<250?'#6cffe0':'#f1fafb')+'" d="'+letters[c]+'"/>';x+=c==='I'?29:85}
put('sentinel_banner.png',raster(svg(1600,420,defs+'<rect width="1600" height="420" fill="#081320"/><g transform="translate(268 210)">'+orbit+'</g><g transform="translate(590 170)" stroke-width="12" stroke-linejoin="round" stroke-linecap="square" fill="none">'+title+'</g>'),1600));

