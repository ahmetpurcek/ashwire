/*
 * The blurred glass of the panels that stand over the map. Left to the browser, each
 * panel is blurred anew for every picture of a scene that is never at rest, and that
 * costs three times as much as the scene. Here one small copy of the picture is
 * blurred once and drawn where the panels are. It looks the same: `--blur` of the
 * tokens, in the same colours and in the same order.
 */
import * as T from 'three';
import { FullScreenQuad, Pass } from 'three/examples/jsm/postprocessing/Pass.js';

const PANELS = '.app-shell :is(.glass, .dv.panel)';
const BLUR = 28, SATURATE = 1.5, BRIGHTNESS = 0.62;   /* as --blur in tokens.css */
const CELL = 8;                                       /* CSS pixels in one pixel of the small copy */

const FLAT = 'varying vec2 vAt;void main(){vAt=uv;gl_Position=vec4(position.xy,0.,1.);}';
const draw = (uniforms: Record<string, T.IUniform>, fragmentShader: string, more: T.ShaderMaterialParameters = {}) =>
  new FullScreenQuad(new T.ShaderMaterial({ uniforms, vertexShader: FLAT, fragmentShader, depthTest: false, depthWrite: false, toneMapped: false, ...more }));

export class SceneGlass extends Pass {
  private small = [0, 1].map(() => new T.WebGLRenderTarget(4, 4, { depthBuffer: false }));
  private size = new T.Vector2(1, 1);
  private step = new T.Vector2();
  private rect = new T.Vector4();
  /* made smaller after the film curve, because the browser too blurs what is on the screen */
  private shrink = draw(
    { uMap: { value: null }, uCell: { value: this.step }, toneMappingExposure: { value: 1 } },
    `varying vec2 vAt;uniform sampler2D uMap;uniform vec2 uCell;
    ${T.ShaderChunk.tonemapping_pars_fragment.replace('uniform float toneMappingExposure;', 'uniform float toneMappingExposure;\n')}
    void main(){vec3 c=vec3(0.);
      for(int x=0;x<4;x++)for(int y=0;y<4;y++){vec3 t=ACESFilmicToneMapping(texture2D(uMap,vAt+(vec2(float(x),float(y))-1.5)*.25*uCell).rgb);c+=mix(pow(t,vec3(.41666))*1.055-.055,t*12.92,vec3(lessThanEqual(t,vec3(.0031308))));}
      gl_FragColor=vec4(c/16.,1.);}`,
  );
  private blur = draw(
    { uMap: { value: null }, uStep: { value: new T.Vector2() } },
    `varying vec2 vAt;uniform sampler2D uMap;uniform vec2 uStep;
    void main(){vec3 c=vec3(0.);float all=0.;
      for(int i=-10;i<=10;i++){float w=exp(-float(i*i)/${(2 * (BLUR / CELL) ** 2).toFixed(2)});c+=w*texture2D(uMap,vAt+uStep*float(i)).rgb;all+=w;}
      gl_FragColor=vec4(c/all,1.);}`,
  );
  private pane = draw(
    { uMap: { value: this.small[0].texture }, uRect: { value: this.rect }, uRound: { value: 0 }, uSize: { value: this.size }, uRatio: { value: 1 } },
    `varying vec2 vAt;uniform sampler2D uMap;uniform vec4 uRect;uniform float uRound,uRatio;uniform vec2 uSize;
    void main(){vec2 at=vec2(gl_FragCoord.x,uSize.y*uRatio-gl_FragCoord.y)/uRatio,q=abs(at-uRect.xy-uRect.zw*.5)-uRect.zw*.5+uRound;
      float off=length(max(q,0.))+min(max(q.x,q.y),0.)-uRound;
      vec3 c=texture2D(uMap,vec2(at.x,uSize.y-at.y)/uSize).rgb;
      c=clamp(mix(vec3(dot(c,vec3(.2126,.7152,.0722))),c,${SATURATE.toFixed(2)}),0.,1.)*${BRIGHTNESS};
      gl_FragColor=vec4(c,clamp(.5-off*uRatio,0.,1.));}`,
    { transparent: true },
  );
  private rounds = new WeakMap<Element, number>();

  constructor(private canvas: HTMLCanvasElement) {
    super();
    this.needsSwap = false;
  }

  setSize() {
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight;
    this.size.set(Math.max(1, w), Math.max(1, h));
    this.step.set(CELL / this.size.x, CELL / this.size.y);
    for (const t of this.small) t.setSize(Math.ceil(this.size.x / CELL), Math.ceil(this.size.y / CELL));
  }

  /** In the chain before the last pass: takes the small copy and blurs it, across and down. */
  render(renderer: T.WebGLRenderer, _write: T.WebGLRenderTarget, read: T.WebGLRenderTarget) {
    const use = (quad: FullScreenQuad) => (quad.material as T.ShaderMaterial).uniforms, [a, b] = this.small;
    use(this.shrink).uMap.value = read.texture;
    use(this.shrink).toneMappingExposure.value = renderer.toneMappingExposure;
    renderer.setRenderTarget(a);
    this.shrink.render(renderer);
    for (const [from, to, x, y] of [[a, b, 1 / a.width, 0], [b, a, 0, 1 / a.height]] as const) {
      use(this.blur).uMap.value = from.texture;
      use(this.blur).uStep.value.set(x, y);
      renderer.setRenderTarget(to);
      this.blur.render(renderer);
    }
  }

  /** After the chain: draws the blurred copy under each panel. From then on the browser need not blur (see atlas.css). */
  place(renderer: T.WebGLRenderer) {
    const u = (this.pane.material as T.ShaderMaterial).uniforms, at = this.canvas.getBoundingClientRect(), auto = renderer.autoClear;
    u.uRatio.value = renderer.getPixelRatio();
    renderer.setRenderTarget(null);
    renderer.autoClear = false;
    renderer.setScissorTest(true);
    for (const el of document.querySelectorAll(PANELS)) {
      const b = el.getBoundingClientRect();
      if (!b.width || !b.height) continue;
      let round = this.rounds.get(el);
      if (round === undefined) this.rounds.set(el, (round = parseFloat(getComputedStyle(el).borderTopLeftRadius) || 0));
      u.uRound.value = Math.min(round, b.width / 2, b.height / 2);
      this.rect.set(b.left - at.left, b.top - at.top, b.width, b.height);
      renderer.setScissor(this.rect.x - 1, this.size.y - this.rect.y - b.height - 1, b.width + 2, b.height + 2);
      this.pane.render(renderer);
    }
    renderer.setScissorTest(false);
    renderer.autoClear = auto;
    this.canvas.dataset.glass = 'true';
  }

  dispose() {
    for (const t of this.small) t.dispose();
    for (const q of [this.shrink, this.blur, this.pane]) {
      (q.material as T.Material).dispose();
      q.dispose();
    }
  }
}
