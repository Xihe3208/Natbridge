(() => {
  const canvas = document.getElementById('dot-background');
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const gl = canvas && canvas.getContext('webgl', {alpha:false, antialias:false, powerPreference:'low-power'});
  if (!gl) return;
  const vertex = 'attribute vec2 a; void main(){ gl_Position=vec4(a,0.0,1.0); }';
  const fragment = `
precision mediump float;
uniform vec2 u_res; uniform float u_phase;
float hash21(vec2 p){ p=fract(p*vec2(234.34,435.345)); p+=dot(p,p+34.23); return fract(p.x*p.y); }
float vnoise(vec2 p){ vec2 i=floor(p),f=fract(p); f=f*f*(3.0-2.0*f); float a=hash21(i),b=hash21(i+vec2(1.0,0.0)),c=hash21(i+vec2(0.0,1.0)),d=hash21(i+vec2(1.0,1.0)); return mix(mix(a,b,f.x),mix(c,d,f.x),f.y); }
float fbm(vec2 p){ float v=0.0,a=0.5; mat2 r=mat2(0.8,0.6,-0.6,0.8); for(int i=0;i<4;i++){ v+=a*vnoise(p); p=r*p*2.1+vec2(1.7,9.2); a*=0.5; } return v; }
vec2 loopOff(){ return vec2(cos(u_phase),sin(u_phase))*0.40; }
void main(){
  vec2 uv=gl_FragCoord.xy/u_res;
  uv.y=1.0-uv.y;
  float ar=u_res.x/u_res.y;
  float cells=clamp(floor(u_res.y/20.475),31.0,88.0);
  vec2 grid=vec2(uv.x*ar,uv.y)*cells;
  vec2 cell=fract(grid)-0.5;
  vec2 p=(uv-0.5)*vec2(ar,1.0)*2.6;
  vec2 q=vec2(fbm(p+loopOff()),fbm(p+vec2(5.2,1.3)-loopOff()));
  float flow=fbm(p+q*1.08+loopOff()*0.55);
  float x=(uv.x-0.5)*ar;

  float snake1=0.50+0.16*sin(x*2.15-u_phase*0.48)+0.055*sin(x*4.40+u_phase*0.22);
  float snake2=0.24+0.10*sin(x*1.72+u_phase*0.36+1.70)+0.035*sin(x*3.35-u_phase*0.18);
  float snake3=0.76+0.10*sin(x*1.88-u_phase*0.31-1.20)+0.040*sin(x*3.80+u_phase*0.16);

  float band1=1.0-smoothstep(0.015,0.20,abs(uv.y-snake1));
  float band2=1.0-smoothstep(0.012,0.115,abs(uv.y-snake2));
  float band3=1.0-smoothstep(0.012,0.115,abs(uv.y-snake3));
  float head=1.0-smoothstep(0.0,0.75,abs(x-0.62*sin(u_phase*0.48)));

  float energy1=band1*(0.55+0.45*flow)+0.16*head*band1;
  float energy2=band2*(0.34+0.30*flow);
  float energy3=band3*(0.30+0.32*(1.0-flow));
  float energy=clamp(max(energy1,max(energy2,energy3)),0.0,1.0);

  float radius=mix(0.105,0.34,energy);
  float dotMask=1.0-smoothstep(radius,radius+0.035,length(cell)*1.42);
  float dotBrightness=0.018+dotMask*(0.16+0.56*energy);
  gl_FragColor=vec4(vec3(dotBrightness),1.0);
}
`;
  function compile(type, source) { const shader=gl.createShader(type); if (!shader) return null; gl.shaderSource(shader,source); gl.compileShader(shader); if (!gl.getShaderParameter(shader,gl.COMPILE_STATUS)) { gl.deleteShader(shader); return null; } return shader; }
  const vs=compile(gl.VERTEX_SHADER,vertex), fs=compile(gl.FRAGMENT_SHADER,fragment); if (!vs || !fs) return;
  const program=gl.createProgram(); if (!program) return; gl.attachShader(program,vs); gl.attachShader(program,fs); gl.linkProgram(program); if (!gl.getProgramParameter(program,gl.LINK_STATUS)) return;
  const buffer=gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER,buffer); gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
  gl.useProgram(program); const position=gl.getAttribLocation(program,'a'); gl.enableVertexAttribArray(position); gl.vertexAttribPointer(position,2,gl.FLOAT,false,0,0);
  const res=gl.getUniformLocation(program,'u_res'), phase=gl.getUniformLocation(program,'u_phase'); let width=0,height=0,start=performance.now();
  function resize() { const dpr=Math.min(window.devicePixelRatio||1,2); width=Math.max(1,Math.floor(innerWidth*dpr)); height=Math.max(1,Math.floor(innerHeight*dpr)); if(canvas.width!==width||canvas.height!==height){canvas.width=width;canvas.height=height;gl.viewport(0,0,width,height);} }
  function frame(now) { resize(); gl.uniform2f(res,width,height); gl.uniform1f(phase,reduced?0:(now-start)/1000*1.08); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); if(!reduced) requestAnimationFrame(frame); }
  addEventListener('resize',resize,{passive:true}); resize(); frame(performance.now());
})();

(() => {
  if (!window.fetch) return;
  document.addEventListener('submit', async event => {
    const form = event.target.closest('#login-form');
    if (!form) return;
    event.preventDefault();
    const button = form.querySelector('button[type=submit]');
    if (button) button.disabled = true;
    try {
      const response = await fetch(form.action, {method:'POST', body:new URLSearchParams(new FormData(form)), credentials:'same-origin', redirect:'manual'});
      if (response.status === 303 || response.type === 'opaqueredirect') {
        window.location.replace('/');
        return;
      }
      if (response.status === 401) {
        const page = new DOMParser().parseFromString(await response.text(), 'text/html');
        const replacement = page.getElementById('login-card');
        const current = document.getElementById('login-card');
        if (replacement && current) { current.replaceWith(replacement); replacement.querySelector('input')?.focus(); return; }
      }
      window.location.assign(response.url || form.action);
    } catch (_) { form.submit(); }
    finally { if (button) button.disabled = false; }
  });
})();
