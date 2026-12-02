import * as THREE from './vendor/three.module.min.js';

const container = document.getElementById('security-scene');
const pauseButton = document.getElementById('toggle-animation');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
let paused = reducedMotion.matches;
let visible = true;
let frame = 0;
let renderer;

function fallback() {
  cancelAnimationFrame(frame);
  renderer?.domElement.remove();
  document.getElementById('scene-fallback').hidden = false;
  document.getElementById('scene-note').textContent = 'Static design reference — 3D is unavailable in this browser. The dashboard still works.';
  pauseButton.hidden = true;
}

try {
  renderer = new THREE.WebGLRenderer({antialias: true, alpha: true, powerPreference: 'low-power'});
  renderer.setPixelRatio(Math.min(devicePixelRatio, 1.5));
  renderer.setClearColor(0xeff8ff, 0);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = .95;
  renderer.transmissionResolutionScale = 0.5;
  container.prepend(renderer.domElement);
  renderer.domElement.setAttribute('aria-hidden', 'true');
  renderer.domElement.addEventListener('webglcontextlost', event => { event.preventDefault(); fallback(); });

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(37, 1, .1, 60);
  camera.position.set(0, .9, 10);
  camera.lookAt(0, -.45, 0);
  scene.add(new THREE.HemisphereLight(0xd8f7ff, 0x193459, 1.2));
  for (const [color, intensity, x, y, z] of [[0xffffff,3,-4,5,6],[0x7adfff,2,4,2,4],[0x2b63ff,2,-3,-1,-3]]) {
    const light = new THREE.DirectionalLight(color, intensity);
    light.position.set(x,y,z); scene.add(light);
  }

  // A local studio environment supplies broad, bright metallic reflections.
  const studio = new THREE.Scene();
  studio.background = new THREE.Color(0x334968);
  const panel = new THREE.MeshBasicMaterial({color: 0xffffff});
  const darkPanel = new THREE.MeshBasicMaterial({color: 0x152640});
  for (const [x,y,z,sx,sy,sz,material] of [
    [-5,3,0,.1,8,8,panel],[5,4,0,.1,5,9,panel],[0,7,0,9,.1,9,panel],
    [0,0,6,2,8,.1,panel],[0,-4,-5,9,3,.1,darkPanel],
  ]) {
    const box = new THREE.Mesh(new THREE.BoxGeometry(sx,sy,sz), material);
    box.position.set(x,y,z); studio.add(box);
  }
  const pmrem = new THREE.PMREMGenerator(renderer);
  const environment = pmrem.fromScene(studio, .02);
  scene.environment = environment.texture;
  pmrem.dispose();

  const silver = new THREE.MeshStandardMaterial({color: 0xc3d3e4, metalness: .96, roughness: .18});
  const blueMetal = new THREE.MeshPhysicalMaterial({color: 0x074388, metalness: .55, roughness: .22, clearcoat: 1});
  const cyan = new THREE.MeshStandardMaterial({color: 0x08bddd, emissive: 0x00b7e8, emissiveIntensity: .5, metalness: .35, roughness: .2});
  const whiteGlow = new THREE.MeshStandardMaterial({color: 0xe7ffff, emissive: 0x54e9ff, emissiveIntensity: 2.3});
  const red = new THREE.MeshStandardMaterial({color: 0xff727c, emissive: 0xff3344, emissiveIntensity: .65, metalness: .25, roughness: .25});
  const sculpture = new THREE.Group(); scene.add(sculpture);
  const gyroscope = new THREE.Group(); sculpture.add(gyroscope);
  const rings = [];
  for (let i=0; i<7; i++) {
    const radius = 1.47 + i*.137;
    const shape = new THREE.Shape(); shape.absarc(0,0,radius,0,Math.PI*2,false);
    const hole = new THREE.Path(); hole.absarc(0,0,radius-.15,0,Math.PI*2,true); shape.holes.push(hole);
    const band = new THREE.Group();
    const geometry = new THREE.ExtrudeGeometry(shape,{depth:.044,bevelEnabled:true,bevelSegments:2,steps:1,bevelSize:.015,bevelThickness:.012,curveSegments:96});
    geometry.center(); band.add(new THREE.Mesh(geometry,silver));
    const edge = new THREE.Mesh(new THREE.TorusGeometry(radius-.012,.009,6,100),cyan); edge.position.z=.04; band.add(edge);
    for (let j=0;j<3;j++) {
      const segment = new THREE.Mesh(new THREE.TorusGeometry(radius-.06,.035,6,24,.36), j===1?blueMetal:cyan);
      segment.rotation.z = j*Math.PI*2/3+i*.31; segment.position.z=.034; band.add(segment);
    }
    band.rotation.set(.45+i*.28, -.6+i*.21, -.72+i*.16);
    band.userData.base = band.rotation.clone();
    band.userData.speed = (i%2 ? -1 : 1)*(.06+i*.012);
    rings.push(band); gyroscope.add(band);
  }

  const shieldShape = new THREE.Shape();
  shieldShape.moveTo(0,1.17); shieldShape.bezierCurveTo(.36,.97,.63,.91,.88,.9);
  shieldShape.lineTo(.86,-.03); shieldShape.bezierCurveTo(.81,-.6,.39,-.99,0,-1.23);
  shieldShape.bezierCurveTo(-.39,-.99,-.81,-.6,-.86,-.03); shieldShape.lineTo(-.88,.9);
  shieldShape.bezierCurveTo(-.63,.91,-.36,.97,0,1.17);
  const shieldGeo = new THREE.ExtrudeGeometry(shieldShape,{depth:.18,bevelEnabled:true,bevelThickness:.065,bevelSize:.055,bevelSegments:4,curveSegments:24});
  const shield = new THREE.Group(); shield.position.z=1.05; sculpture.add(shield);
  const glass = new THREE.MeshPhysicalMaterial({color:0x58c5ff,metalness:.1,roughness:.1,transparent:true,opacity:.25,depthWrite:false,clearcoat:1});
  shield.add(new THREE.Mesh(shieldGeo,glass));
  const shieldBlue = new THREE.MeshPhysicalMaterial({color:0x032c73,metalness:.25,roughness:.25,envMapIntensity:.35,emissive:0x00469d,emissiveIntensity:.3,clearcoat:1});
  const inset = new THREE.Mesh(shieldGeo,shieldBlue); inset.scale.set(.83,.85,.4); inset.position.z=.05; shield.add(inset);
  const rimPoints = shieldShape.getPoints(80).map(p=>new THREE.Vector3(p.x,p.y,.24));
  shield.add(new THREE.Mesh(new THREE.TubeGeometry(new THREE.CatmullRomCurve3(rimPoints,true),140,.018,8,true),whiteGlow));
  const lock = new THREE.Group(); lock.position.set(0,-.04,.4); shield.add(lock);
  const shacklePoints = [];
  shacklePoints.push(new THREE.Vector3(-.3,.05,0));
  for(let i=0;i<=32;i++) { const a=Math.PI-i*Math.PI/32; shacklePoints.push(new THREE.Vector3(Math.cos(a)*.3,.37+Math.sin(a)*.32,0)); }
  shacklePoints.push(new THREE.Vector3(.3,.05,0));
  lock.add(new THREE.Mesh(new THREE.TubeGeometry(new THREE.CatmullRomCurve3(shacklePoints),64,.048,10,false),whiteGlow));
  const bodyShape=new THREE.Shape(); bodyShape.moveTo(-.36,-.43); bodyShape.lineTo(.36,-.43);bodyShape.quadraticCurveTo(.43,-.43,.43,-.36);bodyShape.lineTo(.43,.1);bodyShape.quadraticCurveTo(.43,.17,.36,.17);bodyShape.lineTo(-.36,.17);bodyShape.quadraticCurveTo(-.43,.17,-.43,.1);bodyShape.lineTo(-.43,-.36);bodyShape.quadraticCurveTo(-.43,-.43,-.36,-.43);
  const bodyGeo = new THREE.ExtrudeGeometry(bodyShape,{depth:.12,bevelEnabled:true,bevelSize:.03,bevelThickness:.03,bevelSegments:3});
  lock.add(new THREE.Mesh(bodyGeo,cyan));
  const keyMaterial = new THREE.MeshBasicMaterial({color:0x07396f});
  const keyCircle = new THREE.Mesh(new THREE.CircleGeometry(.075,24),keyMaterial); keyCircle.position.set(0,-.07,.159); lock.add(keyCircle);
  const keyStem = new THREE.Mesh(new THREE.PlaneGeometry(.055,.16),keyMaterial); keyStem.position.set(0,-.18,.16); lock.add(keyStem);

  const base = new THREE.Group(); base.position.y=-2.55; scene.add(base);
  for(const [radius,height,y,material] of [[2.35,.13,0,silver],[2.15,.13,.12,blueMetal],[2.03,.04,.21,silver]]) {
    const mesh = new THREE.Mesh(new THREE.CylinderGeometry(radius,radius+.03,height,100),material); mesh.position.y=y; base.add(mesh);
  }
  for (const radius of [2.17,1.9,1.34]) { const ring=new THREE.Mesh(new THREE.TorusGeometry(radius,.018,8,100),cyan); ring.rotation.x=Math.PI/2; ring.position.y=.25; base.add(ring); }
  function radialTexture() {
    const canvas=document.createElement('canvas');canvas.width=canvas.height=128;
    const ctx=canvas.getContext('2d'); const gradient=ctx.createRadialGradient(64,64,0,64,64,64);
    gradient.addColorStop(0,'rgba(21,116,206,.32)');gradient.addColorStop(.5,'rgba(21,116,206,.1)');gradient.addColorStop(1,'rgba(21,116,206,0)');
    ctx.fillStyle=gradient;ctx.fillRect(0,0,128,128);return new THREE.CanvasTexture(canvas);
  }
  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(7,7),new THREE.MeshBasicMaterial({map:radialTexture(),transparent:true,depthWrite:false}));
  shadow.rotation.x=-Math.PI/2; shadow.position.y=-2.65; scene.add(shadow);

  const packets=[]; const packetGeo=new THREE.BoxGeometry(.13,.13,.13);
  for(let i=0;i<24;i++) { const hostile=i>=16;const mesh=new THREE.Mesh(packetGeo,hostile?red:cyan);mesh.userData={hostile,phase:(i%16)/16,lane:(i%3-1)*.12};scene.add(mesh);packets.push(mesh); }
  const trails=[];
  for(const [a,b,color] of [[[-4,-.55,0],[-1.8,-.55,0],0x20d4ed],[[1.8,-.55,0],[4,-.55,0],0x20d4ed],[[3.6,.95,-.2],[1.9,.95,-.2],0xef8186]]) {
    const line=new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(...a),new THREE.Vector3(...b)]),new THREE.LineBasicMaterial({color,transparent:true,opacity:.35}));scene.add(line);trails.push(line);
  }
  let elapsed=0;let last=performance.now();
  function resize() {
    const {width,height}=container.getBoundingClientRect();if(!width||!height)return;
    renderer.setSize(width,height,false); camera.aspect=width/height;
    camera.position.z=camera.aspect<1.45?9.9:9.2;
    camera.zoom=1.12;
    camera.lookAt(0,-.95,0);
    camera.updateProjectionMatrix();
    if(paused&&visible)renderer.render(scene,camera);
  }
  new ResizeObserver(resize).observe(container);resize();
  function render(now) {
    frame=0;const delta=Math.min((now-last)/1000,.05);last=now;
    if(!paused)elapsed+=delta;
    sculpture.position.y=Math.sin(elapsed*.7)*.065;
    shield.rotation.y=Math.sin(elapsed*.23)*.14;
    rings.forEach((ring,i)=>{ring.rotation.x=ring.userData.base.x+Math.sin(elapsed*.2+i)*.1;ring.rotation.z=ring.userData.base.z+elapsed*ring.userData.speed;});
    packets.forEach((mesh,i)=>{
      const p=(elapsed*.14+mesh.userData.phase)%1;
      if(mesh.userData.hostile) { const bounce=p<.62?p/.62:1-(p-.62)/.38; mesh.position.set(3.8-bounce*1.45,.85+mesh.userData.lane+(p>.62?(p-.62)*(i%2?1:-1):0),-.2);mesh.scale.setScalar(p>.62?.55:1); }
      else {const side=i<8?-1:1;mesh.position.set(side<0?-4+p*2.3:1.75+p*2.3,-.55+mesh.userData.lane,.1);}
      mesh.rotation.set(elapsed*.6+i,elapsed*.8,elapsed*.3);
    });
    renderer.render(scene,camera);
    if(visible&&!document.hidden&&!paused)frame=requestAnimationFrame(render);
  }
  function resume() { if(!frame&&visible&&!document.hidden){last=performance.now();frame=requestAnimationFrame(render);} }
  function syncButton() { pauseButton.textContent=paused?'Resume animation':'Pause animation';pauseButton.setAttribute('aria-pressed',String(paused)); }
  pauseButton.addEventListener('click',()=>{paused=!paused;syncButton();resume();});
  reducedMotion.addEventListener('change',event=>{paused=event.matches;syncButton();resume();});
  document.addEventListener('visibilitychange',()=>{if(document.hidden){cancelAnimationFrame(frame);frame=0;}else resume();});
  window.addEventListener('chakravyuh:view',event=>{visible=event.detail==='welcome';if(!visible){cancelAnimationFrame(frame);frame=0;}else{resize();resume();}});
  window.addEventListener('pagehide',()=>{cancelAnimationFrame(frame);renderer.dispose();environment.dispose();});
  syncButton();resume();
} catch(error) { fallback(); }
