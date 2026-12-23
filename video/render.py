"""Renders the explainer video. Nothing is mocked: commands run and the app is used for real.

    pip install -e . playwright && playwright install chromium
    python video/render.py docs/explainer.mp4      # also needs ffmpeg
"""

from __future__ import annotations

import functools
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ProcessPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
FPS = 30
SCALE = 4 / 3  # 1920x1080 layout -> 2560x1440 pixels
WORKERS = 4


def _launch(p):
    return p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None)


def run_commands(scenes: list[dict]) -> None:
    """Replaces each terminal command with its actual output."""
    env = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
    for step in (step for scene in scenes for step in scene.get("terminal", [])):
        if step.pop("skip_run", False):  # shown as an instruction, not as evidence
            step["lines"] = []
            continue
        run = subprocess.run(
            step["cmd"], shell=True, check=False, capture_output=True, text=True, env=env, cwd=HERE.parent, timeout=60
        )
        step["lines"] = run.stdout.rstrip().split("\n") if run.stdout.strip() else []
        if step.pop("show_exit", False):
            step["lines"].append(f"exit code {run.returncode}")
        # An error message must never end up in the video as if it were the result.
        if step.pop("expect") not in "\n".join(step["lines"]):
            raise SystemExit(f"Unexpected output from: {step['cmd']}\n{run.stdout[-300:]}{run.stderr[-300:]}")


def capture_app(scenes: list[dict], folder: str, output: str) -> None:
    """Takes the screenshots by using the real app, one browser session for the whole video."""
    if not any("capture" in scene for scene in scenes):
        return
    handler = functools.partial(QuietHandler, directory=str(HERE.parent / output))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, sync_playwright() as p:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        browser = _launch(p)
        page = browser.new_page(
            viewport={"width": 1200, "height": 560}, device_scale_factor=2, locale="en-US", reduced_motion="reduce"
        )
        page.goto(f"http://127.0.0.1:{server.server_port}/")
        for number, scene in enumerate(scenes):
            if "capture" not in scene:
                continue
            for action, target, *value in scene.pop("capture"):
                if action == "click":
                    page.locator(target).first.click()
                elif action == "fill":
                    page.fill(target, value[0])
                elif action == "wait":
                    page.locator(target).first.wait_for(timeout=120_000)
                elif action == "top":  # leaves the element at the top of the frame
                    page.locator(target).first.evaluate(
                        "(e, gap) => scrollTo(0, e.getBoundingClientRect().top + scrollY - gap)", (value or [16])[0]
                    )
                else:
                    raise SystemExit(f"Unknown action: {action}")
            page.wait_for_timeout(600)
            path = Path(folder, f"capture{number}.png")
            page.screenshot(path=path)
            scene["image"] = path.as_uri()
        browser.close()
        server.shutdown()


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass


def _open(browser, scenes):
    page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=SCALE)
    page.goto((HERE / "player.html").as_uri())
    total = page.evaluate("data => build(data)", scenes)
    page.evaluate("() => Promise.all([...document.images].map(i => i.decode()))")
    return page, total


def render_part(args) -> None:
    scenes, folder, worker = args
    with sync_playwright() as p:
        browser = _launch(p)
        page, total = _open(browser, scenes)
        for frame in range(worker, round(total * FPS), WORKERS):
            page.evaluate("t => seek(t)", frame / FPS)
            page.screenshot(path=f"{folder}/{frame:05d}.jpg", type="jpeg", quality=96)
        browser.close()


def check_layout(scenes) -> None:
    """Fails if any scene overflows the frame instead of publishing clipped text."""
    with sync_playwright() as p:
        browser = _launch(p)
        page, _ = _open(browser, scenes)
        bad = page.evaluate(
            """() => scenes.flatMap((s, i) => { seek(s.end - .5);
                const cap = s.root.querySelector('.caption')?.getBoundingClientRect().top ?? 1080;
                return [...s.root.children].filter(n => { const r = n.getBoundingClientRect();
                    return r.top < 20 || r.right > 1900 || (!n.matches('.caption') && r.bottom > cap - 10); })
                    .map(n => `scene ${i + 1}: ${n.className || n.tagName}`)
                    .concat(s.steps.some(x => x.at + (x.typed?.length ?? 0) / 32 + 1 > s.end - s.start) ? [`scene ${i + 1}: too short`] : []); })"""
        )
        browser.close()
    if bad:
        raise SystemExit("Layout problems:\n" + "\n".join(bad))


def main(output: str) -> None:
    spec = json.loads((HERE / "scenes.json").read_text(encoding="utf-8"))
    scenes = spec["scenes"]
    with tempfile.TemporaryDirectory() as folder:
        run_commands(scenes)
        capture_app(scenes, folder, spec.get("serve", "."))
        check_layout(scenes)
        with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
            list(pool.map(render_part, [(scenes, folder, w) for w in range(WORKERS)]))
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-framerate", str(FPS), "-i", f"{folder}/%05d.jpg", "-c:v", "libx264",
             "-preset", "slow", "-crf", "17", "-tune", "animation", "-pix_fmt", "yuv420p", "-movflags", "+faststart", output],
            check=True,
        )
    print(f"{output}: {sum(scene['seconds'] for scene in scenes)} s")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "docs/explainer.mp4")
