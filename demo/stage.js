/* Added to the page while filming: a pointer, large titles, and a dark curtain between shots. */
(() => {
  const layer = document.createElement("div");
  layer.innerHTML = `
    <style>
      #film { position: fixed; inset: 0; z-index: 99; pointer-events: none; overflow: hidden; }
      #film .curtain { position: absolute; inset: 0; background: #070a12; opacity: 0; }
      #film .title { position: absolute; inset: 0; display: grid; place-content: center; justify-items: center; gap: 1.6rem; text-align: center; opacity: 0; color: #efe6d6; }
      #film .title b { font: italic 300 3.9rem/1.12 var(--voice); letter-spacing: -0.01em; max-width: 21ch; text-wrap: balance; }
      #film .title span { font: 400 1.25rem/1.5 var(--plain); color: #a9bbd6; max-width: 46ch; text-wrap: balance; }
      #film .title em { font-style: normal; color: #f0a43c; }
      #film .hand { position: absolute; width: 25px; height: 25px; left: 0; top: 0; opacity: 0; filter: drop-shadow(0 2px 5px rgb(0 0 0 / 0.6)); }
      #film .ring { position: absolute; width: 44px; height: 44px; margin: -22px; border: 2px solid #f0a43c; border-radius: 50%; opacity: 0; }
    </style>
    <div class="curtain"></div>
    <div class="title"><b></b><span></span></div>
    <div class="ring"></div>
    <svg class="hand" viewBox="0 0 24 24"><path d="M4 2l15 12.5-7 .8 4 7-2.700 1.400-3.900-7.100L4 21z" fill="#efe6d6" stroke="#070a12" stroke-width="1.300"/></svg>`;
  layer.id = "film";
  document.body.append(layer);
  const part = (name) => layer.querySelector(name);
  const ease = (x) => ((x = Math.min(1, Math.max(0, x))), x * x * (3 - 2 * x));
  let fade = { in: 0, out: 0 };
  let title = null;
  let moves = [];
  let from = { x: 900, y: 560 };
  let scroll = null;
  let clock = 0;

  window.stage = {
    /** How long this shot takes to come out of the dark, and to go back into it. */
    fade: (seconds, out = 0) => (fade = { in: seconds, out }),
    title(big, small = "", start = 0, end = 99) {
      title = { start, end };
      part(".title b").innerHTML = big;
      part(".title span").innerHTML = small;
    },
    noTitle: () => (title = null),
    /** The pointer travels to an element, and clicks when asked. */
    point(find, seconds = 1, click = true) {
      const target = typeof find === "string" ? document.querySelector(find) : find;
      const box = target.getBoundingClientRect();
      moves = [{ target, click, start: clock, seconds, from: { ...from }, to: { x: box.left + box.width * 0.55, y: box.top + box.height * 0.6 } }];
    },
    hideHand: () => ((moves = []), (part(".hand").style.opacity = 0)),
    /** Moves a page smoothly until the element is near its top. */
    scrollTo(box, target, seconds, gap = 70) {
      const to = box.scrollTop + target.getBoundingClientRect().top - box.getBoundingClientRect().top - gap;
      scroll = { box, start: clock, seconds, from: box.scrollTop, to };
    },
    button: (text) => [...document.querySelectorAll("button, summary")].find((b) => b.textContent.trim().startsWith(text)),
    heading: (text) => [...document.querySelectorAll("h1, h2, h3")].find((h) => h.textContent.trim().startsWith(text)),
    /** Goes to the line of the story that contains these words. */
    goTo(words, later = 0.01) {
      const { tale, goTo } = story.getState();
      const beat = tale.beats.find((b) => new RegExp(words, "i").test(b.say));
      if (!beat) throw new Error(`No line contains "${words}"`);
      goTo(beat.start + later);
      story.setState({ playing: true });
    },
    line() {
      const { tale, t, playing } = story.getState();
      return (playing && tale && document.querySelector("main")?.dataset.begun === "true" && tale.beats.findLast((b) => b.start <= t)?.say) || "";
    },
    at(seconds, length) {
      clock = seconds;
      const dark = Math.max(fade.in ? 1 - ease(seconds / fade.in) : 0, fade.out ? ease((seconds - length + fade.out) / fade.out) : 0);
      part(".curtain").style.opacity = dark;
      const t = title;
      part(".title").style.opacity = t ? Math.min(ease((seconds - t.start) / 0.7), 1 - ease((seconds - t.end + 0.6) / 0.6)) : 0;
      const move = moves[0];
      if (move) {
        const k = ease((seconds - move.start) / move.seconds);
        from = { x: move.from.x + (move.to.x - move.from.x) * k, y: move.from.y + (move.to.y - move.from.y) * k - Math.sin(k * Math.PI) * 26 };
        part(".hand").style.opacity = 1;
        part(".hand").style.transform = `translate(${from.x}px, ${from.y}px)`;
        const after = seconds - move.start - move.seconds;
        if (move.click && after >= 0) {
          part(".ring").style.left = `${from.x}px`;
          part(".ring").style.top = `${from.y}px`;
          part(".ring").style.opacity = Math.max(0, 1 - after / 0.45);
          part(".ring").style.transform = `scale(${0.3 + after * 1.6})`;
          if (!move.done && after >= 0.08) {
            move.done = true;
            move.target.click();
          }
        }
      }
      if (scroll) {
        const k = ease((seconds - scroll.start) / scroll.seconds);
        scroll.box.scrollTop = scroll.from + (scroll.to - scroll.from) * k;
        if (k === 1) scroll = null;
      }
    },
    /** A new shot starts at second zero again. */
    cut() {
      clock = 0;
      scroll = null;
      moves = [];
      title = null;
      fade = { in: 0, out: 0 };
      part(".hand").style.opacity = 0;
      part(".ring").style.opacity = 0;
    },
  };
})();
