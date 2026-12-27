# Code guide — Networking Lab

## The idea
The project is 100 stations, each in its own file, and the build bundles them into a single offline HTML file. No framework, no libraries: plain JavaScript and canvas.

## Files
```
template.html          the shell, with /*{{STYLES}}*/, /*{{CORE}}*/, /*{{STATIONS}}*/
styles.css             all styling
core.js                the engine
station-NN-<name>.js   one station per file
build.mjs              the bundler
Networking-Lab.html    the output (never edit by hand)
```

## The engine (core.js)
- `LAB.define({...})` registers a station. Each station file calls it once.
- `LAB.i18n` handles translation: every string is written `api.t('عربي', 'English')`. Arabic is the default, the choice is stored in `localStorage['nlab.lang']`, and `?lang=en` overrides it from the URL.
- Routing: `#/s12` opens station 12, `#/check` runs the self-test.
- `api.stage({ratio})` creates the canvas with a resize observer. **Every station must end with `st.setDraw(draw)`**: the observer clears the canvas when the size changes, so a one-off `draw()` leaves a blank stage after the first resize.
- `api.ui.*` builds controls: `slider`, `segmented`, `toggle`, `text`, `button`. Each takes a `{ar, en}` label and an `oninput`/`onchange` handler.
- `api.metric({label})` is a big-number card under the stage, updated with `.set(value)`.
- `api.fields(rows, title)` is the field panel: an array of `{k, v}` shown as a table, like a real header.
- `api.setTakeaway(html)` writes the closing line.
- `api.anim(fn)` runs a drawing loop that stops when the station unmounts.
- `window.NET` is the drawing kit: `bg`, `grid`, `text`, `rr`, `link`, `dev`, `pkt`, `arrow`, `stack`, `strip`, `ip`, `mac`.

## Station contract
```js
LAB.define({
  id: 'unique-slug', num: 42, category: 'tcp',
  icon: '<svg .../>',
  title:    { ar: '...', en: '...' },
  subtitle: { ar: '...', en: '...' },
  card:     { ar: '...', en: '...' },
  fact:     { ar: '...', en: '...' },
  tryThis:  { ar: '...', en: '...' },
  source:   { label: 'RFC ...', url: '...' },
  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    function draw() { /* drawing */ }
    api.ui.slider(api.panel, {...});
    api.setTakeaway(api.t('...', '...'));
    st.setDraw(draw);        // required
  }
});
```

## Adding a station
1. Create `station-101-<name>.js` following the contract.
2. Add it to the file list in `build.mjs` if the glob does not pick it up.
3. Run `node build.mjs`.
4. Open `Networking-Lab.html#/check`, which must print `fails=0`.

## Drawing rules
- Set `ctx.direction = 'ltr'` for numeric or Latin strings. Canvas inherits page direction, so digits inside an Arabic context get reordered.
- Never concatenate a number before Arabic text in one string; use parentheses or put the number in a `sub` slot.
- The drawing must stay readable at 360px wide.
- Headless Chrome throttles `requestAnimationFrame`, so every station seeds a meaningful static first frame.

## Translation
Every visible string has both languages. No Arabic is buried in the HTML. When you add a term, add both, or the check will flag it.
