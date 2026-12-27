// ==========================================================================
// Networking Lab — المحرّك الأساسي (core)
// مسؤول عن خمسة أشياء:
//   1) تسجيل المحطات المئة (كل محطة ملف مستقل يسجّل نفسه عبر LAB.define).
//   2) اللغة: عربي/إنجليزي مع حفظ اختيار المستخدم على جهازه.
//   3) التنقّل بين الفهرس والمحطات عبر الـ hash في العنوان (#/s37).
//   4) المكوّنات المشتركة: المنزلقات، بطاقات الأرقام، لوحة الرسم canvas،
//      وجدول الحقول الحيّة (هيدر الإطار/الـIP/الـTCP بأرقامه الحقيقية).
//   5) عدّة رسم الشبكة: أجهزة (مضيف/سويتش/راوتر/سيرفر)، خطوط، باكيتات،
//      وحساب العناوين (تحويل IP ↔ رقم، الأقنعة، الشبكة/البث/المدى).
// كل محطة تستقبل كائن api وتبني داخله واجهتها ورسمها بنفسها.
// ==========================================================================
(function () {
  'use strict';

  var LAB = (window.LAB = window.LAB || { stations: [], errors: [] });
  // سجل المحطات: كل ملف محطة ينادي LAB.define({...}) وقت التحميل.
  // الترتيب على الشاشة يعتمد على s.num وليس على ترتيب التحميل.
  LAB.define = function (s) { LAB.stations.push(s); };

  var LS_LANG = 'nlab.lang';
  var DEFAULT_LANG = 'ar';
  // اللغة الحالية: تُقرأ من ?lang=ar|en في العنوان (مفيدة للعرض على بروجكتور)،
  // وإلا من localStorage، وإلا العربية. أي اختيار جديد يُحفظ كافتراضي على الجهاز.
  LAB.lang = (function () {
    try {
      var forced = new URLSearchParams(location.search).get('lang');
      if (forced === 'ar' || forced === 'en') return forced;
    } catch (e) {}
    try { return localStorage.getItem(LS_LANG) || DEFAULT_LANG; } catch (e) { return DEFAULT_LANG; }
  })();
  LAB.t = function (ar, en) { return LAB.lang === 'ar' ? ar : en; };
  // اختيار النص المناسب من كائن {ar, en}. كل نص في المحطات يُكتب بالشكل ده
  // حتى تبقى كل محطة ثنائية اللغة بدون تكرار منطق اللغة.
  LAB.pick = function (o) {
    if (o == null) return '';
    if (typeof o === 'string') return o;
    return o[LAB.lang] != null ? o[LAB.lang] : o.en;
  };
  // تنسيق الأرقام: فاصلة آلاف (1,234) وعدد منازل عشرية محدد.
  LAB.fmt = function (v, d) {
    if (v == null || isNaN(v)) return '—';
    var n = Number(v);
    var s = (d == null) ? String(Math.round(n)) : n.toFixed(d);
    return s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  };

  // ------------------------------------------------------------------------
  // تصنيفات المحطات الثمانية. كل محطة تعلن تصنيفها في تعريفها (category)،
  // والفهرس يستخدم هذه القائمة للفلترة والعرض.
  LAB.CATS = [
    { id: 'layers',     ar: 'طبقات ونماذج',      en: 'Layers & models',    color: '#37d6c2' },
    { id: 'ethernet',   ar: 'إيثرنت وسويتشات',   en: 'Ethernet & switching', color: '#4aa8e0' },
    { id: 'addressing', ar: 'عنونة وتقسيم',      en: 'Addressing & subnets', color: '#f7b23f' },
    { id: 'routing',    ar: 'توجيه',             en: 'Routing',            color: '#9a8cf8' },
    { id: 'transport',  ar: 'نقل: TCP وUDP',     en: 'Transport: TCP/UDP', color: '#ef6472' },
    { id: 'services',   ar: 'خدمات وويب',        en: 'Services & web',     color: '#5bd97a' },
    { id: 'edge',       ar: 'أطراف وأمن',        en: 'Edge & security',    color: '#e879a6' },
    { id: 'ops',        ar: 'تشغيل وإصلاح',      en: 'Ops & troubleshooting', color: '#8fb4ff' }
  ];
  LAB.cat = function (id) {
    for (var i = 0; i < LAB.CATS.length; i++) if (LAB.CATS[i].id === id) return LAB.CATS[i];
    return { id: id || '', ar: '', en: '', color: '#93a6c0' };
  };

  // أيقونات SVG مضمّنة (بدون أي ملف خارجي)، تُستخدم في الترويسة والبطاقات.
  var ICON = {
    spark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L4.5 13.5H11l-1 8.5 9-12h-6.5z"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></svg>',
    next: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg>',
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/></svg>',
    net: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="4.5" r="2.2"/><circle cx="4.5" cy="19" r="2.2"/><circle cx="19.5" cy="19" r="2.2"/><path d="M12 6.7v5.1M12 11.8L5.6 17.2M12 11.8l6.4 5.4"/></svg>'
  };
  LAB.ICON = ICON;

  var app = document.getElementById('app');
  var rafId = null;
  var cleanupFns = [];
  var stageRefs = [];

  // تنظيف كامل قبل الانتقال لمحطة أخرى: إيقاف حلقة الرسم، فصل ResizeObserver،
  // وتنفيذ أي دالة تنظيف سجّلتها المحطة — بدون ذلك تبقى حلقات رسم تعمل في الخلفية.
  function stopAll() {
    if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
    stageRefs.forEach(function (fn) { try { fn(); } catch (e) {} });
    stageRefs = [];
    cleanupFns.forEach(function (fn) { try { fn(); } catch (e) {} });
    cleanupFns = [];
  }

  /* ---------------- controls ---------------- */
  function ctl(panel, label) {
    var d = document.createElement('div');
    d.className = 'ctl';
    d.innerHTML = '<div class="ctl-head"><span class="ctl-label">' + label + '</span><span class="ctl-val"></span></div>';
    panel.appendChild(d);
    return d;
  }

  var ui = {
    // منزلق: يبني عنوانًا + قيمة حالية + شريط سحب، وينادي oninput مع كل حركة.
    // اتجاه الشريط LTR دائمًا حتى لا ينقلب سلوك السحب في الواجهة العربية.
    slider: function (panel, o) {
      var d = ctl(panel, LAB.pick(o.label));
      var valEl = d.querySelector('.ctl-val');
      var inp = document.createElement('input');
      inp.type = 'range';
      inp.className = 'range';
      inp.min = o.min; inp.max = o.max; inp.step = o.step == null ? 1 : o.step;
      inp.value = o.value;
      d.appendChild(inp);
      var fmt = o.format || function (v) { return LAB.fmt(v, o.digits); };
      function show() { valEl.textContent = fmt(Number(inp.value)); }
      inp.addEventListener('input', function () { show(); if (o.oninput) o.oninput(Number(inp.value)); });
      show();
      return {
        input: inp,
        set: function (v) { inp.value = v; show(); },
        get value() { return Number(inp.value); }
      };
    },
    // أزرار اختيار (segmented): خيار واحد ظاهر كـ«مفعّل».
    segmented: function (panel, o) {
      var d = ctl(panel, LAB.pick(o.label));
      var seg = document.createElement('div');
      seg.className = 'seg';
      var btns = o.options.map(function (op) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'seg-btn';
        b.textContent = LAB.pick(op.label);
        b.addEventListener('click', function () {
          btns.forEach(function (x) { x.classList.remove('on'); });
          b.classList.add('on');
          if (o.onchange) o.onchange(op.value);
        });
        seg.appendChild(b);
        return b;
      });
      d.appendChild(seg);
      if (o.value != null) {
        var i = o.options.map(function (x) { return x.value; }).indexOf(o.value);
        if (i >= 0) btns[i].classList.add('on');
      }
      return { select: function (v) { btns.forEach(function (x) { x.classList.remove('on'); }); var i = o.options.map(function (x) { return x.value; }).indexOf(v); if (i >= 0) btns[i].classList.add('on'); } };
    },
    // مفتاح تشغيل/إيقاف بنفس نمط الأزرار، مع نص مختلف لكل حالة.
    toggle: function (panel, o) {
      var d = ctl(panel, LAB.pick(o.label));
      var seg = document.createElement('div');
      seg.className = 'seg';
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'seg-btn' + (o.value ? ' on' : '');
      var offLabel = LAB.pick(o.offLabel || { ar: 'متوقف', en: 'Off' });
      var onLabel = LAB.pick(o.onLabel || { ar: 'مفعّل', en: 'On' });
      var state = !!o.value;
      function paint() { b.textContent = state ? onLabel : offLabel; b.classList.toggle('on', state); }
      b.addEventListener('click', function () { state = !state; paint(); if (o.onchange) o.onchange(state); });
      seg.appendChild(b);
      d.appendChild(seg);
      paint();
      return { get value() { return state; }, set: function (v) { state = !!v; paint(); } };
    },
    // حقل نص قصير (بحث/إدخال عنوان أو اسم): تُستخدم في محطات تحتاج إدخالًا من الطالب.
    text: function (panel, o) {
      var d = ctl(panel, LAB.pick(o.label));
      var inp = document.createElement('input');
      inp.type = 'text';
      inp.className = 'search';
      inp.style.width = '100%';
      inp.value = o.value || '';
      inp.maxLength = o.maxLength || 60;
      inp.setAttribute('dir', 'ltr');
      inp.addEventListener('input', function () { if (o.oninput) o.oninput(inp.value); });
      d.appendChild(inp);
      return { el: inp, get value() { return inp.value; }, set: function (v) { inp.value = v; } };
    },
    // زر تنفيذ فعل (أرسل باكيت، ابدأ المصافحة، اجمع باكيتات...).
    button: function (panel, o) {
      var d = document.createElement('div');
      d.className = 'ctl';
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn' + (o.ghost ? ' ghost' : '');
      b.innerHTML = LAB.pick(o.label);
      b.addEventListener('click', function () { if (o.onclick) o.onclick(b); });
      d.appendChild(b);
      panel.appendChild(d);
      return { el: b, setLabel: function (html) { b.innerHTML = html; } };
    }
  };
  LAB.ui = ui;

  /* ---------------- stage ---------------- */
  // لوحة الرسم: تنشئ canvas داخل الحاوية، وتضبط أبعادها الفيزيائية على
  // devicePixelRatio حتى لا تبدو ضبابية، وتراقب تغيّر العرض بـ ResizeObserver.
  function makeStage(host, o) {
    o = o || {};
    var cv = document.createElement('canvas');
    cv.className = 'cv';
    host.appendChild(cv);
    var ctx = cv.getContext('2d');
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var W = 0, H = 0;
    var ratio = o.ratio || 0.58;
    var paint = null;
    var api = {
      ctx: ctx, canvas: cv,
      get w() { return W; }, get h() { return H; },
      fit: fit, redraw: fit,
      // تسجيل دالة الرسم: تُنادى مرة الآن، ثم عند كل تغيّر في حجم اللوحة.
      // بدونها يتغيّر حجم canvas عند التحميل فيُمسح الرسم ولا يعود.
      setDraw: function (fn) { paint = fn; fn(); }
    };
    function fit() {
      var r = host.getBoundingClientRect();
      W = Math.max(300, Math.round(r.width));
      H = Math.max(170, Math.round(W * ratio));
      cv.width = Math.round(W * dpr);
      cv.height = Math.round(H * dpr);
      cv.style.height = H + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (o.onResize) o.onResize(W, H);
      if (paint) paint();
      else if (o.onDraw) o.onDraw(ctx, W, H);
    }
    var ro = new ResizeObserver(function () { fit(); });
    ro.observe(host);
    stageRefs.push(function () { ro.disconnect(); });
    fit();
    return api;
  }

  // بطاقة رقم واحدة (metric): عنوان + قيمة + وحدة. تُعاد دالة set لتحديث القيمة.
  // القيمة تُغلَّف بمحرفَي LRI/PDI حتى تظهر الأرقام والوحدات بترتيب صحيح في RTL.
  function makeMetric(host, o) {
    var tile = document.createElement('div');
    tile.className = 'metric';
    tile.innerHTML = '<div class="m-val"><span class="m-num">—</span><span class="m-unit"></span></div><div class="m-lab"></div>';
    host.appendChild(tile);
    var numEl = tile.querySelector('.m-num');
    var unitEl = tile.querySelector('.m-unit');
    tile.querySelector('.m-lab').textContent = LAB.pick(o.label);
    if (o.unit) unitEl.textContent = LAB.pick(o.unit);
    return {
      el: tile,
      set: function (v, unit) { numEl.textContent = '\u2066' + v + '\u2069'; if (unit != null) unitEl.textContent = unit; },
      tone: function (color) { numEl.style.color = color || ''; }
    };
  }

  // جدول الحقول الحيّة: يعرض قيم الهيدر الفعلية (عنوان MAC، TTL، أعلام،
  // أرقام تسلسل، منافذ). كل صف {k, v, note}، والقيمة بخط ثابت العرض
  // لتقرأ الأرقام بسرعة. تُعاد دالة set لتبديل الصفوف مع كل خطوة.
  function makeFields(host) {
    var el = host;
    el.className = 'fields';
    var api = {
      el: el,
      set: function (rows, title) {
        var html = title ? '<div class="fh">' + title + '</div>' : '';
        html += '<div class="frows">' + rows.map(function (r) {
          return '<div class="frow"><span class="fk">' + r.k + '</span>' +
            '<span class="fv" dir="ltr">' + r.v + '</span>' +
            (r.note ? '<span class="fn">' + r.note + '</span>' : '') + '</div>';
        }).join('') + '</div>';
        el.innerHTML = html;
      },
      hide: function () { el.innerHTML = ''; }
    };
    return api;
  }

  /* ---------------- عدّة رسم الشبكة ---------------- */
  // LAB.net: كل ما تحتاجه المحطات لرسم الشبكة وحساب العناوين.
  // الغرض: لا تكرّر كل محطة نفس دوال الرسم والحساب.
  var NET = (LAB.net = {});
  // المحطات تستخدم NET مباشرة (اختصار للقراءة)، فهو يُعرَّض على window.
  window.NET = NET;
  NET.C = {
    bg0: '#050a14', bg1: '#03060c',
    teal: '#37d6c2', blue: '#4aa8e0', amber: '#f7b23f', violet: '#9a8cf8',
    red: '#ef6472', green: '#5bd97a', pink: '#e879a6', dim: '#93a6c0',
    line: 'rgba(120,160,200,0.32)'
  };

  // خلفية متدرّجة موحّدة لكل المحطات.
  NET.bg = function (ctx, w, h) {
    ctx.clearRect(0, 0, w, h);
    var g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, NET.C.bg0); g.addColorStop(1, NET.C.bg1);
    ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
  };

  // شبكة خلفية خفيفة تساعد على تقدير المسافات في مشاهد الشابكة.
  NET.grid = function (ctx, w, h, step) {
    step = step || 34;
    ctx.save();
    ctx.strokeStyle = 'rgba(90,130,170,0.10)'; ctx.lineWidth = 1;
    for (var x = 0; x < w; x += step) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
    for (var y = 0; y < h; y += step) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
    ctx.restore();
  };

  // نص عادي أو بمحاذاة محددة. o = {size, color, align, weight, mono}
  NET.text = function (ctx, str, x, y, o) {
    o = o || {};
    ctx.save();
    ctx.font = (o.weight || 600) + ' ' + (o.size || 11) + 'px ' +
      (o.mono ? 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace' : '"Noto Kufi Arabic",system-ui,sans-serif');
    ctx.fillStyle = o.color || 'rgba(200,215,235,0.9)';
    // اتجاه الكتابة LTR افتراضيًا حتى لا تنقلب الأرقام والوحدات في واجهة RTL
    // (مثل «120 B» تظهر «B 120»). o.rtl = true للنص العربي الخالص إن لزم.
    ctx.direction = o.rtl ? 'rtl' : 'ltr';
    ctx.textAlign = o.align || 'left';
    ctx.textBaseline = o.baseline || 'alphabetic';
    ctx.fillText(str, x, y);
    ctx.restore();
  };

  // مستطيل بزوايا دائرية (يُستخدم لكل الأجهزة والصناديق).
  NET.rr = function (ctx, x, y, w, h, r) {
    r = Math.min(r == null ? 6 : r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  };

  // خط ربط بين جهازين. o = {color, dash, width, label, flow}
  NET.link = function (ctx, x1, y1, x2, y2, o) {
    o = o || {};
    ctx.save();
    ctx.strokeStyle = o.color || NET.C.line;
    ctx.lineWidth = o.width || 1.6;
    if (o.dash) ctx.setLineDash(o.dash);
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    ctx.restore();
    if (o.label) {
      NET.text(ctx, o.label, (x1 + x2) / 2, (y1 + y2) / 2 - 6,
        { size: 9.5, color: o.labelColor || 'rgba(160,185,215,0.75)', align: 'center', mono: !!o.mono });
    }
  };

  // جهاز على الشاشة: مضيف، لابتوب، سويتش، راوتر، سيرفر، سحابة، جدار ناري،
  // نقطة وصول لاسلكية، هاتف. o = {color, label, sub, active, r}
  NET.dev = function (ctx, x, y, kind, o) {
    o = o || {};
    var col = o.color || NET.C.teal;
    var s = o.r || 15;
    ctx.save();
    ctx.translate(x, y);
    ctx.lineWidth = 1.6;
    ctx.strokeStyle = col;
    ctx.fillStyle = o.active ? 'rgba(55,214,194,0.18)' : 'rgba(12,22,36,0.9)';
    if (o.active) { ctx.shadowColor = col; ctx.shadowBlur = 14; }
    if (kind === 'host' || kind === 'server') {
      // شاشة + حامل (المضيف) أو صندوقان متراكبان (السيرفر)
      if (kind === 'host') {
        NET.rr(ctx, -s, -s * 0.72, s * 2, s * 1.28, 3); ctx.fill(); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(0, s * 0.56); ctx.lineTo(0, s * 0.92); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(-s * 0.45, s * 0.94); ctx.lineTo(s * 0.45, s * 0.94); ctx.stroke();
      } else {
        NET.rr(ctx, -s, -s, s * 2, s * 0.6, 2); ctx.fill(); ctx.stroke();
        NET.rr(ctx, -s, -s * 0.3, s * 2, s * 0.6, 2); ctx.fill(); ctx.stroke();
        NET.rr(ctx, -s, s * 0.4, s * 2, s * 0.6, 2); ctx.fill(); ctx.stroke();
      }
    } else if (kind === 'laptop') {
      NET.rr(ctx, -s, -s * 0.7, s * 2, s * 1.15, 2); ctx.fill(); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(-s * 1.2, s * 0.62); ctx.lineTo(s * 1.2, s * 0.62);
      ctx.lineTo(s * 0.95, s * 0.85); ctx.lineTo(-s * 0.95, s * 0.85); ctx.closePath();
      ctx.fill(); ctx.stroke();
    } else if (kind === 'phone') {
      NET.rr(ctx, -s * 0.55, -s, s * 1.1, s * 2, 3); ctx.fill(); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(-s * 0.2, s * 0.82); ctx.lineTo(s * 0.2, s * 0.82); ctx.stroke();
    } else if (kind === 'switch') {
      // صندوق أفقي + أربع فتحات وأسهم تبديل
      NET.rr(ctx, -s * 1.25, -s * 0.62, s * 2.5, s * 1.24, 3); ctx.fill(); ctx.stroke();
      for (var i = 0; i < 4; i++) {
        ctx.fillStyle = o.active ? 'rgba(55,214,194,0.5)' : 'rgba(120,160,200,0.35)';
        ctx.fillRect(-s * 0.95 + i * s * 0.5, -s * 0.18, s * 0.28, s * 0.34);
      }
    } else if (kind === 'router') {
      // دايرة + أربع أسهم للاتجاهات
      ctx.beginPath(); ctx.arc(0, 0, s, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.strokeStyle = col; ctx.lineWidth = 1.4;
      [[-1, 0], [1, 0], [0, -1], [0, 1]].forEach(function (d) {
        ctx.beginPath(); ctx.moveTo(d[0] * s * 0.25, d[1] * s * 0.25);
        ctx.lineTo(d[0] * s * 0.72, d[1] * s * 0.72); ctx.stroke();
        ctx.beginPath(); ctx.arc(d[0] * s * 0.72, d[1] * s * 0.72, 1.6, 0, 6.3); ctx.fillStyle = col; ctx.fill();
      });
    } else if (kind === 'cloud') {
      ctx.beginPath();
      ctx.arc(-s * 0.55, s * 0.12, s * 0.55, 0, 6.3);
      ctx.arc(s * 0.1, -s * 0.25, s * 0.7, 0, 6.3);
      ctx.arc(s * 0.7, s * 0.16, s * 0.5, 0, 6.3);
      ctx.fill(); ctx.stroke();
    } else if (kind === 'firewall') {
      // حيطة طوب: الصفوف متبادلة، علامة على الفلترة
      var rows = 3, cols = 4, bw = s * 2 / cols, bh = s * 1.4 / rows;
      for (var r = 0; r < rows; r++) {
        for (var c = 0; c < cols; c++) {
          var off = (r % 2) * bw * 0.5;
          ctx.fillRect(-s + c * bw + off * 0.5, -s * 0.7 + r * bh, bw * 0.92, bh * 0.86);
        }
      }
      ctx.strokeRect(-s, -s * 0.7, s * 2, s * 1.4);
    } else if (kind === 'ap') {
      NET.rr(ctx, -s * 0.6, s * 0.1, s * 1.2, s * 0.6, 2); ctx.fill(); ctx.stroke();
      for (var k = 1; k <= 3; k++) {
        ctx.beginPath(); ctx.arc(0, s * 0.1, s * 0.4 * k, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke();
      }
    } else {
      ctx.beginPath(); ctx.arc(0, 0, s, 0, 6.3); ctx.fill(); ctx.stroke();
    }
    ctx.restore();
    if (o.label) {
      NET.text(ctx, o.label, x, y + s + 14, { size: 10.5, align: 'center', color: o.labelColor || 'rgba(215,228,245,0.92)' });
    }
    if (o.sub) {
      NET.text(ctx, o.sub, x, y + s + 26, { size: 9.5, align: 'center', color: 'rgba(147,166,192,0.9)', mono: true });
    }
  };

  // باكيت: مستطيل صغير ملوّن بعنوان قصير (مثل SYN أو DNS) يتحرك على الخط.
  NET.pkt = function (ctx, x, y, label, o) {
    o = o || {};
    var col = o.color || NET.C.teal;
    var w = o.w || Math.max(26, String(label).length * 6.6 + 12);
    var h = o.h || 18;
    ctx.save();
    ctx.shadowColor = col; ctx.shadowBlur = o.glow === false ? 0 : 10;
    ctx.fillStyle = o.fill || 'rgba(8,20,30,0.95)';
    NET.rr(ctx, x - w / 2, y - h / 2, w, h, 4);
    ctx.fill();
    ctx.lineWidth = 1.4; ctx.strokeStyle = col; ctx.stroke();
    ctx.restore();
    NET.text(ctx, label, x, y + 3.6, { size: o.size || 9.5, align: 'center', color: col, mono: true });
    return { w: w, h: h };
  };

  // سهم اتجاه (يُستخدم لتوضيح مسار الباكيت واتجاه الـACK).
  NET.arrow = function (ctx, x1, y1, x2, y2, o) {
    o = o || {};
    ctx.save();
    ctx.strokeStyle = o.color || NET.C.teal;
    ctx.lineWidth = o.width || 1.6;
    if (o.dash) ctx.setLineDash(o.dash);
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    var a = Math.atan2(y2 - y1, x2 - x1), L = o.head || 7;
    ctx.beginPath(); ctx.moveTo(x2, y2);
    ctx.lineTo(x2 - L * Math.cos(a - 0.4), y2 - L * Math.sin(a - 0.4));
    ctx.lineTo(x2 - L * Math.cos(a + 0.4), y2 - L * Math.sin(a + 0.4));
    ctx.closePath(); ctx.fillStyle = o.color || NET.C.teal; ctx.fill();
    ctx.restore();
  };

  // مكدّس طبقات: صناديق فوق بعضها بأسماء الطبقات (OSI أو TCP/IP).
  // layers = [{name, sub, color}]. يرسم من الأعلى للأسفل.
  NET.stack = function (ctx, x, y, w, h, layers, o) {
    o = o || {};
    var n = layers.length, gap = o.gap == null ? 4 : o.gap;
    var lh = (h - gap * (n - 1)) / n;
    layers.forEach(function (L, i) {
      var yy = y + i * (lh + gap);
      var col = L.color || NET.C.teal;
      ctx.save();
      ctx.fillStyle = L.active ? col + '33' : 'rgba(12,22,36,0.9)';
      NET.rr(ctx, x, yy, w, lh, 4); ctx.fill();
      ctx.lineWidth = L.active ? 1.8 : 1.1;
      ctx.strokeStyle = L.active ? col : 'rgba(120,160,200,0.28)';
      ctx.stroke();
      ctx.restore();
      NET.text(ctx, L.name, x + 9, yy + lh / 2 + 3.8, { size: o.size || 10.5, color: L.active ? col : 'rgba(200,215,235,0.88)' });
      if (L.sub) NET.text(ctx, L.sub, x + w - 9, yy + lh / 2 + 3.8, { size: 9, align: 'right', color: 'rgba(147,166,192,0.85)', mono: true });
    });
  };

  // شريط مقاطع (إطار/هيدر/حقول): يرسم أجزاءً متناسبة مع أحجامها بالبايت،
  // ويكتب اسم كل مقطع وحجمه لو فيه مساحة. يُعيد مواضع المقاطع لرسم مؤشرات فوقها.
  NET.strip = function (ctx, x, y, w, h, segs, o) {
    o = o || {};
    var total = 0;
    segs.forEach(function (s) { total += s.b || 1; });
    var scale = w / (o.span || total);
    var out = [], cx = x;
    segs.forEach(function (s) {
      var ww = Math.max(o.min || 8, (s.b || 1) * scale);
      ctx.fillStyle = (s.c || NET.C.teal) + '2e';
      ctx.strokeStyle = s.c || NET.C.teal;
      ctx.lineWidth = o.lw || 1.2;
      NET.rr(ctx, cx, y, ww, h, o.r == null ? 3 : o.r);
      ctx.fill(); ctx.stroke();
      if (ww > 22) NET.text(ctx, s.n, cx + ww / 2, y + h / 2 + 4, { size: o.size || 9.5, align: 'center', color: s.c || NET.C.teal, mono: true });
      if (ww > 34 && o.bytes !== false) NET.text(ctx, (s.b || 0) + 'B', cx + ww / 2, y + h + 12, { size: 8.5, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      out.push({ x: cx, w: ww, seg: s });
      cx += ww + (o.gap == null ? 1.5 : o.gap);
    });
    return { segs: out, end: cx };
  };

  /* ---------------- حساب العناوين ---------------- */
  // كل الحساب بأعداد صحيحة 32-بت بدون إشارة، حتى لا تخطئ المقارنات.
  var IP = (NET.ip = {
    // "192.168.1.10" → 3232235786
    toInt: function (s) {
      var p = String(s).trim().split('.');
      if (p.length !== 4) return null;
      var n = 0;
      for (var i = 0; i < 4; i++) {
        var v = Number(p[i]);
        if (!(v >= 0 && v <= 255) || p[i] === '' || isNaN(v)) return null;
        n = (n * 256) + v;
      }
      return n >>> 0;
    },
    // 3232235786 → "192.168.1.10"
    toStr: function (n) {
      n = n >>> 0;
      return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
    },
    // عدد بتات 1 في القناع = طول البادئة (/24 → 24).
    prefixOf: function (maskInt) {
      var n = maskInt >>> 0, c = 0;
      for (var i = 31; i >= 0; i--) { if ((n >>> i) & 1) c++; else break; }
      return c;
    },
    // طول البادئة → قناع كعدد صحيح (24 → 255.255.255.0).
    maskInt: function (prefix) {
      return prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - prefix)) >>> 0);
    },
    net: function (ipInt, prefix) { return (ipInt & NET.ip.maskInt(prefix)) >>> 0; },
    bcast: function (ipInt, prefix) {
      var m = NET.ip.maskInt(prefix);
      return ((ipInt & m) | (~m >>> 0)) >>> 0;
    },
    // عدد العناوين القابلة للاستخدام: 2^(32-p) − 2، ما عدا /31 و/32 (RFC 3021).
    hosts: function (prefix) {
      if (prefix >= 32) return 1;
      if (prefix === 31) return 2;
      return Math.pow(2, 32 - prefix) - 2;
    },
    // هل العنوان داخل الشبكة؟ (نفس البادئة)
    inNet: function (ipInt, netInt, prefix) {
      return NET.ip.net(ipInt, prefix) === (netInt >>> 0);
    },
    // هل النص عنوان IPv4 صحيح؟
    valid: function (s) { return NET.ip.toInt(s) !== null; }
  });

  // عنوان MAC: "aa:bb:cc:dd:ee:ff" — OUI أول 3 بايتات، والباقي خاص بالجهاز.
  var MAC = (NET.mac = {
    valid: function (s) { return /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(String(s).trim()); },
    isMulticast: function (s) {
      var b = parseInt(String(s).split(':')[0], 16);
      return (b & 1) === 1;
    },
    isLocal: function (s) {
      var b = parseInt(String(s).split(':')[0], 16);
      return (b & 2) === 2;
    },
    oui: function (s) { return String(s).split(':').slice(0, 3).join(':').toUpperCase(); },
    // MAC بثّ كامل: ff:ff:ff:ff:ff:ff
    BCAST: 'ff:ff:ff:ff:ff:ff'
  });

  /* ---------------- chrome ---------------- */
  function headerHTML() {
    return '<header class="topbar"><div class="wrap topbar-in">' +
      '<a class="brand" href="#/" style="color:inherit"><span class="dot">' + ICON.net + '</span>' +
      '<span><span class="bt">' + LAB.t('مختبر الشبكات', 'Networking Lab') + '</span>' +
      '<span class="bs">' + LAB.t('مئة محطة · باكيت واحد يمشي قدامك', '100 STATIONS · ONE PACKET, HOP BY HOP') + '</span></span></a>' +
      '<span class="spacer"></span>' +
      '<div class="langswitch">' +
      '<button data-lang="ar" class="' + (LAB.lang === 'ar' ? 'on' : '') + '">عربي</button>' +
      '<button data-lang="en" class="' + (LAB.lang === 'en' ? 'on' : '') + '">EN</button>' +
      '</div></div></header>';
  }

  // حالة الفهرس: نص البحث + التصنيف المختار (فارغ = الكل). تُحفظ في الذاكرة فقط.
  var indexFilter = { q: '', cat: '' };

  function cardHTML(s) {
    var c = LAB.cat(s.category);
    return '<a class="fact-card" href="#/s' + s.num + '" data-cat="' + (s.category || '') + '">' +
      '<div class="fc-top"><span class="fc-num">' + (s.num < 10 ? '0' + s.num : s.num) + '</span>' +
      '<span class="fc-icon" style="color:' + c.color + ';background:' + c.color + '18;border-color:' + c.color + '38">' + (s.icon || ICON.net) + '</span></div>' +
      '<h3>' + LAB.pick(s.title) + '</h3>' +
      '<p>' + LAB.pick(s.card) + '</p>' +
      '<span class="go"><span class="dot" style="background:' + c.color + '"></span>' + LAB.pick(c) + ' ' + ICON.next + '</span></a>';
  }

  // الفهرس: يُبنى مرة واحدة عند عرض الصفحة الرئيسية، والفلترة تتحكم في إظهار
  // البطاقات عبر سمة data-cat ونص البحث — بدون أي تهيئة لمحطة غير مفتوحة.
  function applyFilter() {
    var q = (indexFilter.q || '').trim().toLowerCase();
    var cat = indexFilter.cat || '';
    var shown = 0;
    var cards = app.querySelectorAll('.fact-card');
    for (var i = 0; i < cards.length; i++) {
      var el = cards[i];
      var okCat = !cat || el.getAttribute('data-cat') === cat;
      var okQ = !q || el.getAttribute('data-search').indexOf(q) >= 0;
      var vis = okCat && okQ;
      el.style.display = vis ? '' : 'none';
      if (vis) shown++;
    }
    var counter = document.getElementById('idxCount');
    if (counter) counter.textContent = shown + ' / ' + LAB.stations.length;
    var empty = document.getElementById('idxEmpty');
    if (empty) empty.style.display = shown ? 'none' : '';
  }

  function homeHTML() {
    var list = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; });
    var cards = list.map(function (s) {
      var html = cardHTML(s);
      var search = (LAB.pick(s.title) + ' ' + LAB.pick(s.card) + ' ' + (s.title.en || '') + ' ' + (s.card.en || '') + ' ' + (s.id || '')).toLowerCase();
      return html.replace('<a class="fact-card"', '<a data-search="' + search.replace(/"/g, '&quot;') + '" class="fact-card"');
    }).join('');

    var chips = '<button class="chip' + (indexFilter.cat ? '' : ' on') + '" data-cat="">' +
      LAB.t('الكل', 'All') + '</button>' +
      LAB.CATS.map(function (c) {
        return '<button class="chip' + (indexFilter.cat === c.id ? ' on' : '') + '" data-cat="' + c.id + '" style="--c:' + c.color + '">' +
          LAB.pick(c) + '</button>';
      }).join('');

    return '<main class="wrap">' +
      '<section class="hero">' +
      '<span class="kicker">' + LAB.t('١٠٠ محطة · محاكاة تفاعلية', '100 STATIONS · INTERACTIVE') + '</span>' +
      '<h1>' + LAB.t('الشابكة كلها… <em>باكيت واحد في كل مرة</em>', 'The whole network… <em>one packet at a time</em>') + '</h1>' +
      '<p class="lead">' + LAB.t(
        'كل محطة موقف شبكة حقيقي: تبعت باكيت، تكسر خط، تغيّر قناع، تفتح مصافحة — وتشوف الهيدر الفعلي لكل طبقة بالأرقام، والأثر اللي بيحصل على الشبكة.',
        'Every station is a real network situation: send a packet, cut a link, change a mask, open a handshake — and watch the actual header at every layer, with the numbers, and what it does to the network.') + '</p>' +
      '</section>' +
      '<section class="idxbar">' +
      '<input id="idxSearch" class="search" type="search" placeholder="' + LAB.t('ابحث في المحطات… (TTL، ARP، VLAN)', 'Search stations… (TTL, ARP, VLAN)') + '" value="' + (indexFilter.q || '').replace(/"/g, '&quot;') + '">' +
      '<div class="chips">' + chips + '</div>' +
      '<div class="idxcount" id="idxCount">' + LAB.stations.length + ' / ' + LAB.stations.length + '</div>' +
      '</section>' +
      '<section class="grid">' + cards + '</section>' +
      '<p class="idxempty" id="idxEmpty" style="display:none">' + LAB.t('مفيش محطة بالاسم ده. جرّب كلمة تانية.', 'No station matches that. Try another word.') + '</p>' +
      '<footer class="footer"><div class="cols"><span><b>' + LAB.t('مختبر الشبكات', 'Networking Lab') + '</b> — ' +
      LAB.t('أداة تدريس، مش بديل عن الكتاب.', 'a teaching tool, not a textbook.') + '</span>' +
      '<span>' + LAB.t('الأرقام من RFCs والمراجع · الرسومات توضيحية', 'numbers from RFCs and references · drawings are schematics') + '</span></div></footer>' +
      '</main>';
  }

  function bindIndex() {
    var input = document.getElementById('idxSearch');
    if (input) {
      input.addEventListener('input', function () { indexFilter.q = input.value; applyFilter(); });
      input.addEventListener('keydown', function (e) { if (e.key === 'Escape') { input.value = ''; indexFilter.q = ''; applyFilter(); } });
    }
    app.querySelectorAll('.chip').forEach(function (b) {
      b.addEventListener('click', function () {
        indexFilter.cat = b.getAttribute('data-cat');
        app.querySelectorAll('.chip').forEach(function (x) { x.classList.remove('on'); });
        b.classList.add('on');
        applyFilter();
      });
    });
    applyFilter();
  }

  function byNum(n) {
    for (var i = 0; i < LAB.stations.length; i++) if (LAB.stations[i].num === n) return LAB.stations[i];
    return null;
  }

  // بناء صفحة المحطة: الترقيم، العنوان، الجملة العلمية، لوحة الرسم،
  // جدول الحقول الحيّة، بطاقات الأرقام، لوحة التحكم، «الخلاصة»، وسطر المصدر.
  function stationHTML(num) {
    var s = byNum(num);
    if (!s) return '';
    var total = LAB.stations.length;
    var rail = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; }).map(function (x) {
      return '<a href="#/s' + x.num + '" class="' + (x.num === num ? 'on' : '') + '" title="' + LAB.pick(x.title) + '">' + x.num + '</a>';
    }).join('');

    return '<div class="wrap"><nav class="rail">' + rail + '</nav></div>' +
      '<main class="wrap station">' +
      '<div class="eyebrow"><span>' + LAB.t('المحطة', 'STATION') + ' ' + num + ' / ' + total + '</span>' +
      '<span class="pill" style="background:' + LAB.cat(s.category).color + '18;border-color:' + LAB.cat(s.category).color + '55;color:' + LAB.cat(s.category).color + '">' + LAB.pick(LAB.cat(s.category)) + '</span>' +
      (s.schematic ? '<span class="pill">' + LAB.t('رسم توضيحي', 'schematic') + '</span>' : '') +
      '<span>' + LAB.pick(s.subtitle || { ar: '', en: '' }) + '</span></div>' +
      '<h1>' + LAB.pick(s.title) + '</h1>' +
      '<p class="fact">' + LAB.pick(s.fact) + '</p>' +
      '<div class="station-grid">' +
      '<section class="card stage-card"><div class="stage"></div>' +
      '<div class="stage-note"><span>' + LAB.t('حرّك المتغيّر وشوف الشبكة بتتغيّر', 'Move the control and watch the network change') + '</span>' +
      '<span class="badge">' + LAB.t('أرقام حقيقية', 'real numbers') + '</span></div>' +
      '<div class="fields"></div>' +
      '<div class="metrics"></div></section>' +
      '<aside class="card controls"><h2>' + LAB.t('لوحة التحكم', 'CONTROLS') + '</h2><div class="panel"></div>' +
      '<div class="hint">' + LAB.pick(s.tryThis || { ar: '', en: '' }) + '</div></aside>' +
      '</div>' +
      '<div class="takeaway"><div class="tk">' + ICON.spark + '</div><div class="tx"></div></div>' +
      '<div class="station-foot">' +
      '<span>' + LAB.t('المصدر', 'Source') + ': <a href="' + s.source.url + '" target="_blank" rel="noopener">' + s.source.label + '</a></span>' +
      '<span>' + LAB.t('الأرقام من المصدر · الرسم توضيحي مبسّط', 'numbers from the source · drawing is a simplified schematic') + '</span>' +
      '</div>' +
      '<div class="navrow">' +
      '<button class="navbtn" id="prevBtn"' + (num <= 1 ? ' disabled' : '') + '>' + ICON.back + LAB.t('السابقة', 'Previous') + '</button>' +
      '<button class="navbtn" id="allBtn">' + ICON.grid + LAB.t('كل المحطات', 'All stations') + '</button>' +
      '<button class="navbtn" id="nextBtn"' + (num >= total ? ' disabled' : '') + '>' + LAB.t('التالية', 'Next') + ICON.next + '</button>' +
      '</div></main>';
  }

  // تشغيل المحطة: تجهيز كائن api ثم نداء s.init(api).
  // أي خطأ داخل محطة لا يُسقط التطبيق كله، بل يظهر مكان اللوحة ويُسجَّل.
  function initStation(num) {
    var s = byNum(num);
    var stageEl = app.querySelector('.stage');
    var panelEl = app.querySelector('.panel');
    var metricsEl = app.querySelector('.metrics');
    var fieldsEl = app.querySelector('.fields');
    var takeEl = app.querySelector('.takeaway .tx');
    var api = {
      t: LAB.t, pick: LAB.pick, fmt: LAB.fmt, lang: LAB.lang, num: num, station: s, ui: ui,
      panel: panelEl,
      stage: function (o) { return makeStage(stageEl, o); },
      metric: function (o) { return makeMetric(metricsEl, o); },
      fields: function (rows, title) { var f = makeFields(fieldsEl); if (rows) f.set(rows, title); return f; },
      setTakeaway: function (html) { takeEl.innerHTML = html; },
      anim: function (fn) {
        if (rafId) cancelAnimationFrame(rafId);
        var last = 0;
        // حلقة الرسم: requestAnimationFrame مع فرق الزمن dt بالثواني
        // (محدود بـ 0.05 ثانية حتى لا تقفز الحركة بعد تجميد التبويب).
        function step(ts) {
          var dt = last ? Math.min(0.05, (ts - last) / 1000) : 0.016;
          last = ts;
          try { fn(dt, ts / 1000); } catch (e) { console.error(e); cancelAnimationFrame(rafId); return; }
          rafId = requestAnimationFrame(step);
        }
        rafId = requestAnimationFrame(step);
      },
      onCleanup: function (fn) { cleanupFns.push(fn); }
    };
    try {
      s.init(api);
    } catch (err) {
      LAB.errors.push({ num: num, msg: String(err && err.message || err) });
      console.error('station init failed', err);
      stageEl.innerHTML = '<div style="padding:32px;color:#ef6472;font-size:14px">' +
        LAB.t('المحطة لم تُحمّل. افتح الـ console.', 'Station failed to load. Check the console.') + '</div>';
    }
  }

  // فحص آلي: يفتح كل محطة بالترتيب ويسجّل أي خطأ تهيئة. يُستخدم في البناء
  // (chrome --headless --dump-dom '#/check') حتى لا تدخل محطة مكسورة للملف النهائي.
  function runCheck() {
    var out = [];
    var list = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; });
    document.documentElement.lang = 'en';
    document.documentElement.dir = 'ltr';
    for (var i = 0; i < list.length; i++) {
      var num = list[i].num;
      app.innerHTML = stationHTML(num);
      initStation(num);
      if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
      var bad = LAB.errors.filter(function (e) { return e.num === num; });
      out.push((bad.length ? 'FAIL ' : 'ok   ') + num + ' ' + (list[i].id || '') + (bad.length ? ' :: ' + bad[0].msg : ''));
      // إيقاف أي حلقة رسم بدأت داخل المحطة قبل الانتقال لغيرها
      stageRefs.forEach(function (fn) { try { fn(); } catch (e) {} });
      cleanupFns.forEach(function (fn) { try { fn(); } catch (e) {} });
    }
    var fails = LAB.errors.length;
    var summary = 'CHECK total=' + list.length + ' fails=' + fails;
    app.innerHTML = '<pre id="checkout">' + summary + '\n' + out.join('\n') + '</pre>';
    document.title = summary;
  }

  // التوجيه: يقرأ العنوان (#/s37 مثلًا)، يعيد بناء الصفحة، يضبط اتجاه المستند،
  // ويربط أزرار اللغة والتنقل. يُنادى عند كل تغيير في الـ hash.
  function render() {
    stopAll();
    if (/^#\/check/.test(location.hash || '')) { runCheck(); return; }
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    var num = m ? Number(m[1]) : 0;
    document.documentElement.lang = LAB.lang;
    document.documentElement.dir = LAB.lang === 'ar' ? 'rtl' : 'ltr';
    app.innerHTML = headerHTML() + (num ? stationHTML(num) : homeHTML());

    app.querySelectorAll('.langswitch button').forEach(function (b) {
      b.addEventListener('click', function () {
        var l = b.getAttribute('data-lang');
        if (l === LAB.lang) return;
        LAB.lang = l;
        try { localStorage.setItem(LS_LANG, l); } catch (e) {}
        render();
      });
    });

    if (num) {
      var s = byNum(num);
      document.title = (s ? LAB.pick(s.title) : '') + ' · ' + LAB.t('مختبر الشبكات', 'Networking Lab');
      initStation(num);
      // توسيط شريط المحطات على المحطة المفتوحة، عشان مع 100 محطة
      // المحطة الحالية تبان في النص مش بره الشاشة.
      var railEl = app.querySelector('.rail');
      var onEl = app.querySelector('.rail a.on');
      if (railEl && onEl) {
        try { onEl.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (e) {}
      }
      var prev = document.getElementById('prevBtn');
      var next = document.getElementById('nextBtn');
      var all = document.getElementById('allBtn');
      if (prev) prev.addEventListener('click', function () { location.hash = '#/s' + (num - 1); });
      if (next) next.addEventListener('click', function () { location.hash = '#/s' + (num + 1); });
      if (all) all.addEventListener('click', function () { location.hash = '#/'; });
    } else {
      document.title = LAB.t('مختبر الشبكات', 'Networking Lab');
      bindIndex();
    }
    window.scrollTo(0, 0);
  }

  window.addEventListener('hashchange', render);
  // اختصار لوحة المفاتيح: السهم يمين/شمال للتنقل، مع تجاهل الاختصار أثناء الكتابة.
  window.addEventListener('keydown', function (e) {
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    if (!m) return;
    if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
    var n = Number(m[1]);
    if (e.key === 'ArrowRight' && n < LAB.stations.length) location.hash = '#/s' + (n + 1);
    if (e.key === 'ArrowLeft' && n > 1) location.hash = '#/s' + (n - 1);
  });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', render);
  else render();
})();
