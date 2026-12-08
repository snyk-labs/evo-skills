const fs=require('fs');const code=fs.readFileSync(process.argv[2],'utf8');
function mk(tag){return {tag,children:[],attrs:{},style:{},dataset:{},hidden:false,set textContent(v){this._t=v},get textContent(){return this._t},set innerHTML(v){this.children=[]},
 appendChild(c){this.children.push(c);return c},append(...c){this.children.push(...c)},setAttribute(k,v){this.attrs[k]=v},addEventListener(){},getBoundingClientRect(){return{left:0,top:0}},get firstChild(){return this.children[0]||mk('x')},get lastChild(){return this.children.at(-1)||mk('x')}}}
const byId={};global.document={getElementById:id=>byId[id]||(byId[id]=mk(id)),createElement:mk,createElementNS:(n,t)=>mk(t),createTextNode:t=>({t})};
global.window={innerWidth:1200};global.localStorage={getItem(){return null},setItem(){}};
eval(code);
const count=(n,t)=>(n.tag===t?1:0)+(n.children||[]).reduce((a,c)=>a+count(c,t),0);
console.log('ledger rows',byId.ledger.children.length/2,'svg rects A',count(byId.chartA,'rect'),'newgrid cols',byId.newgrid.children.length,'delta',byId.delta.children.length);
