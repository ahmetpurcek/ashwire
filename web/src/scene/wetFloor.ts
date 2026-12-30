import * as T from 'three';
import { Reflector } from 'three/examples/jsm/objects/Reflector.js';
import type { Stage } from './stage';

/** Dark, a little wet ground. The reflection costs a second picture, so only a strong card draws it. */
export function wetFloor(stage: Stage, size: number, fade: number, y: number): T.Object3D {
  if (!stage.rich) {
    const m = new T.Mesh(new T.CircleGeometry(size / 2, 48).rotateX(-Math.PI / 2), new T.MeshStandardMaterial({ color: '#101013', roughness: 0.45, metalness: 0.5, envMapIntensity: 0.3 }));
    m.position.y = y;
    m.receiveShadow = true;
    return m;
  }
  const shader = {
    name: 'WetFloor',
    uniforms: { color: { value: null }, tDiffuse: { value: null }, textureMatrix: { value: null }, uFade: { value: fade } },
    vertexShader: `uniform mat4 textureMatrix;varying vec4 vUv4;varying vec3 vAt;void main(){vUv4=textureMatrix*vec4(position,1.);vAt=(modelMatrix*vec4(position,1.)).xyz;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
    fragmentShader: `uniform sampler2D tDiffuse;uniform float uFade;varying vec4 vUv4;varying vec3 vAt;
      float h(vec2 p){return fract(sin(dot(p,vec2(12.9,78.2)))*43758.5);}
      float n(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h(i),h(i+vec2(1,0)),f.x),mix(h(i+vec2(0,1)),h(i+1.),f.x),f.y);}
      void main(){vec2 uv=vUv4.xy/vUv4.w;float w=n(vAt.xz*.55)*.6+n(vAt.xz*2.3)*.4;vec2 o=vec2(.0016,.0055)*(1.2+w*2.2);vec3 c=vec3(0.);
        for(int i=-2;i<=2;i++)c+=texture2D(tDiffuse,uv+vec2(o.x*float(i)*.8+(w-.5)*.006,o.y*float(i))).rgb*(i==0?.28:.18);
        float d=length(vAt.xz)/uFade,f=exp(-d*d);
        vec3 q=vec3(.0037,.0037,.0044)*(.7+.6*n(vAt.xz*8.))+c*.28*(.45+.75*smoothstep(.3,.75,w));
        gl_FragColor=vec4(mix(vec3(.003,.003,.0037),q,f),1.);}`,
  };
  const m = new Reflector(new T.PlaneGeometry(size, size), { textureWidth: 960, textureHeight: 540, multisample: 0, shader });
  m.rotation.x = -Math.PI / 2;
  m.position.y = y;
  const draw = m.onBeforeRender;
  m.onBeforeRender = (r, s, c, ...rest) => {
    const mask = c.layers.mask;
    c.layers.disable(1);
    draw.call(m, r, s, c, ...rest);
    c.layers.mask = mask;
  };
  return m;
}
