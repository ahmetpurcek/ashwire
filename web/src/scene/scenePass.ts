import * as T from 'three';
import { FullScreenQuad, Pass } from 'three/examples/jsm/postprocessing/Pass.js';

/** Things on this layer move by themselves. All others only change when new data arrives. */
export const LIVELY = 3;

/**
 * Draws the scene. While the camera stands still, everything that does not move is
 * drawn once, sharp, and kept with its depth; each frame then only adds what moves.
 * So a small graphics card can show every pixel of a large screen.
 */
export class ScenePass extends Pass {
  /** the camera stands still: use the kept picture */
  still = false;
  /** the kept picture is out of date */
  stale = true;
  private kept: T.WebGLRenderTarget;
  private quad: FullScreenQuad;

  /** `direct`: the target smooths edges itself, nothing is kept */
  constructor(private scene: T.Scene, private camera: T.PerspectiveCamera, private direct: boolean) {
    super();
    this.needsSwap = false;
    this.kept = new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: 4, depthTexture: new T.DepthTexture(4, 4, T.UnsignedIntType) });
    this.quad = new FullScreenQuad(
      new T.ShaderMaterial({
        uniforms: { uColor: { value: this.kept.texture }, uDepth: { value: this.kept.depthTexture } },
        vertexShader: 'varying vec2 vAt;void main(){vAt=uv;gl_Position=vec4(position.xy,0.,1.);}',
        fragmentShader: 'uniform sampler2D uColor,uDepth;varying vec2 vAt;void main(){gl_FragColor=vec4(texture2D(uColor,vAt).rgb,1.);gl_FragDepth=texture2D(uDepth,vAt).r;}',
        depthFunc: T.AlwaysDepth,
      }),
    );
  }

  setSize(width: number, height: number) {
    this.kept.setSize(width, height);
    this.stale = true;
  }

  render(renderer: T.WebGLRenderer, _write: T.WebGLRenderTarget, read: T.WebGLRenderTarget) {
    const { scene, camera } = this, target = this.renderToScreen ? null : read, layers = camera.layers.mask, auto = renderer.autoClear;
    renderer.autoClear = true;
    if (!this.still) {
      /* Smooth edges cost most when every step of the picture has them: here only the scene does. */
      renderer.setRenderTarget(this.direct ? target : this.kept);
      renderer.render(scene, camera);
      if (!this.direct) {
        renderer.setRenderTarget(target);
        this.quad.render(renderer);
        this.stale = true;
      }
      renderer.autoClear = auto;
      return;
    }
    if (this.stale) {
      this.stale = false;
      camera.layers.disable(LIVELY);
      renderer.setRenderTarget(this.kept);
      renderer.render(scene, camera);
    }
    renderer.setRenderTarget(target);
    this.quad.render(renderer);
    const ground = scene.background;
    scene.background = null;
    renderer.autoClear = false;
    camera.layers.set(LIVELY);
    renderer.render(scene, camera);
    camera.layers.mask = layers;
    scene.background = ground;
    renderer.autoClear = auto;
  }

  dispose() {
    this.kept.depthTexture?.dispose();
    this.kept.dispose();
    (this.quad.material as T.Material).dispose();
    this.quad.dispose();
  }
}
