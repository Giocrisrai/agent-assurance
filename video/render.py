"""Renders the explainer video. Terminal output is real: every command runs here.

    pip install -e . playwright && playwright install chromium
    python video/render.py docs/explainer.mp4      # also needs ffmpeg
"""

from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
FPS = 30
SCALE = 4 / 3  # 1920x1080 layout -> 2560x1440 pixels
WORKERS = 4


def load_scenes() -> list[dict]:
    """Reads scenes.json and replaces each command with its actual output."""
    scenes = json.loads((HERE / "scenes.json").read_text(encoding="utf-8"))
    env = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
    for scene in scenes:
        if "image" in scene:
            scene["image"] = (HERE / scene["image"]).resolve().as_uri()
        for step in scene.get("terminal", []):
            if step.pop("skip_run", False):  # shown as an instruction, not as evidence
                step["lines"] = []
                continue
            run = subprocess.run(
                step["cmd"], shell=True, capture_output=True, text=True, env=env, cwd=HERE.parent, timeout=60
            )
            step["lines"] = run.stdout.rstrip().split("\n") if run.stdout.strip() else []
            if step.pop("show_exit", False):
                step["lines"].append(f"exit code {run.returncode}")
    return scenes


def _open(browser, scenes):
    page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=SCALE)
    page.goto((HERE / "player.html").as_uri())
    total = page.evaluate("data => build(data)", scenes)
    page.evaluate("() => Promise.all([...document.images].map(i => i.decode()))")
    return page, total


def _launch(p):
    return p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None)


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
                    .concat(s.steps.some(x => x.at + .6 > s.end - s.start) ? [`scene ${i + 1}: too short`] : []); })"""
        )
        browser.close()
    if bad:
        raise SystemExit("Layout problems:\n" + "\n".join(bad))


def main(output: str) -> None:
    scenes = load_scenes()
    check_layout(scenes)
    with tempfile.TemporaryDirectory() as folder:
        with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
            list(pool.map(render_part, [(scenes, folder, w) for w in range(WORKERS)]))
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-framerate", str(FPS), "-i", f"{folder}/%05d.jpg", "-c:v", "libx264",
             "-preset", "slow", "-crf", "17", "-tune", "animation", "-pix_fmt", "yuv420p", "-movflags", "+faststart", output],
            check=True,
        )


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "docs/explainer.mp4")
