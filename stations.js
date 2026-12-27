LAB.define({
  id: 'osi-encap', num: 1, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="4" width="18" height="4" rx="1.2"/><rect x="3" y="10" width="18" height="4" rx="1.2"/><rect x="3" y="16" width="18" height="4" rx="1.2"/></svg>',
  title: { ar: 'الباكيت بيتكسّى وهو نازل الطبقات', en: 'A packet gets wrapped as it goes down the stack' },
  subtitle: { ar: 'التغليف في نموذج OSI', en: 'Encapsulation in the OSI model' },
  card: { ar: 'كل طبقة بتضيف هيدرها الخاص حوالين البيانات، والطبقة اللي تحت مش بتفهم غير هيدرها هي.', en: 'Every layer adds its own header around the data; the layer below only understands its own header.' },
  fact: {
    ar: 'لما تبعت طلب HTTP، البيانات بتتحط في «مظروف» جديد عند كل طبقة: TLS بيضيف سجل مشفّر، TCP بيضيف منافذ ورقم تسلسل (20 بايت)، IPv4 بيضيف عناوين و TTL (20 بايت)، وإيثرنت بيضيف عناوين MAC (14 بايت + 4 بايت فحص FCS). طلب 120 بايت بيطلع على السلك 199 بايت — يعني 40% منه هيدرات. والطبقة اللي تحت بتشيل هيدر اللي فوق كأنه «بيانات» ومش بتقراه.',
    en: 'Sending an HTTP request means a new envelope at every layer: TLS adds an encrypted record, TCP adds ports and a sequence number (20 bytes), IPv4 adds addresses and a TTL (20 bytes), and Ethernet adds MAC addresses (14 bytes plus a 4-byte FCS). A 120-byte request leaves the wire as 199 bytes, so 40% of it is headers. Each layer treats the header above it as payload and never reads inside.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «ابعت» وشوف المظروف بيكبر طبقة طبقة، واقرأ هيدر كل طبقة في الجدول تحت الرسم.',
    en: '<b>Try this:</b> press Send and watch the envelope grow layer by layer, reading each layer header in the table under the drawing.'
  },
  schematic: true,
  source: { label: 'RFC 791 (IPv4), RFC 9293 (TCP), IEEE 802.3 frame format', url: 'https://en.wikipedia.org/wiki/OSI_model' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    // الطبقات من الأعلى (7) للأسفل (1)، وكل واحدة تعرف الهيدر اللي بتضيفه بالبايت.
    var LAYERS = [
      { n: 7, ar: 'التطبيقات', en: 'Application', hdr: 0, col: '#37d6c2' },
      { n: 6, ar: 'التقديم/التشفير', en: 'Presentation', hdr: 21, col: '#4aa8e0' },
      { n: 5, ar: 'الجلسة', en: 'Session', hdr: 0, col: '#7ed0ff' },
      { n: 4, ar: 'النقل', en: 'Transport', hdr: 20, col: '#ef6472' },
      { n: 3, ar: 'الشابكة', en: 'Network', hdr: 20, col: '#f7b23f' },
      { n: 2, ar: 'ربط البيانات', en: 'Data link', hdr: 18, col: '#9a8cf8' },
      { n: 1, ar: 'الفيزيائية', en: 'Physical', hdr: 0, col: '#5bd97a' }
    ];
    var payload = 120, step = 6, playing = false, acc = 0; // نبدأ بالمظروف الكامل

    var mTotal = api.metric({ label: { ar: 'الحجم على السلك', en: 'On the wire' }, unit: 'B' });
    var mHdr = api.metric({ label: { ar: 'هيدرات', en: 'Headers' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'نسبة الهيدر', en: 'Overhead' }, unit: '%' });

    var fld = api.fields();

    // جدول الحقول: لكل طبقة الهيدر الفعلي اللي بتضيفه بأرقامه.
    function fieldsFor(i) {
      var L = LAYERS[i];
      if (!L) return [{ k: api.t('الحالة', 'State'), v: api.t('لسه ما اتبعتش', 'not sent yet') }];
      if (L.n === 7) return [
        { k: 'HTTP', v: 'GET /index.html HTTP/1.1' },
        { k: api.t('الحجم', 'size'), v: payload + ' B' },
        { k: api.t('ملاحظة', 'note'), v: api.t('لسه مفيش هيدر — دي البيانات نفسها', 'no header yet — this is the data') }
      ];
      if (L.n === 6) return [
        { k: 'TLS record', v: 'type=23 ver=0x0303 len=' + (payload + 16) },
        { k: api.t('إضافي', 'added'), v: '5 + 16 (MAC) = 21 B' },
        { k: api.t('ملاحظة', 'note'), v: api.t('التشفير بيحصل هنا — الباقي كله مشفّر', 'encryption happens here — everything after is ciphertext') }
      ];
      if (L.n === 5) return [{ k: api.t('الجلسة', 'Session'), v: api.t('صفر بايت على السلك', '0 bytes on the wire') }];
      if (L.n === 4) return [
        { k: 'src port', v: '49152' }, { k: 'dst port', v: '443' },
        { k: 'seq', v: '1043' }, { k: 'flags', v: 'PSH,ACK' },
        { k: api.t('الحجم', 'size'), v: '20 B' }
      ];
      if (L.n === 3) return [
        { k: 'src', v: '192.168.1.10' }, { k: 'dst', v: '93.184.216.34' },
        { k: 'TTL', v: '64' }, { k: 'proto', v: '6 (TCP)' },
        { k: api.t('الحجم', 'size'), v: '20 B' }
      ];
      if (L.n === 2) return [
        { k: 'dst MAC', v: 'aa:00:5e:00:53:01' }, { k: 'src MAC', v: '3c:22:fb:11:0a:7d' },
        { k: 'type', v: '0x0800 (IPv4)' }, { k: api.t('الحجم', 'size'), v: '14 + 4 FCS = 18 B' }
      ];
      return [
        { k: api.t('الوسيط', 'Medium'), v: '1000BASE-T' },
        { k: api.t('الإشارة', 'Signal'), v: api.t('نبضات كهربية — مفيش هيدر', 'electrical symbols — no header') },
        { k: api.t('الحجم', 'size'), v: (totalBytes() + 8) + ' B ' + api.t('مع الديباجة', 'with preamble') }
      ];
    }

    function totalBytes() {
      var s = payload;
      for (var i = 0; i <= step && i < LAYERS.length; i++) s += LAYERS[i].hdr;
      return s;
    }
    function hdrBytes() { return totalBytes() - payload; }

    // المقاطع المرسومة: البيانات + هيدر كل طبقة اتفتحت لحد الخطوة الحالية.
    function segments() {
      var segs = [{ name: api.t('بيانات', 'data'), bytes: payload, col: '#37d6c2' }];
      for (var i = 0; i <= step && i < LAYERS.length; i++) {
        if (!LAYERS[i].hdr) continue;
        var nm = LAYERS[i].n === 6 ? 'TLS' : LAYERS[i].n === 4 ? 'TCP' : LAYERS[i].n === 3 ? 'IPv4' : 'Eth+FCS';
        segs.push({ name: nm, bytes: LAYERS[i].hdr, col: LAYERS[i].col });
      }
      return segs;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      NET.grid(ctx, w, h, 30);
      var sw = Math.min(300, w * 0.36);
      NET.text(ctx, api.t('مكدّس الطبقات', 'the stack'), 16, 18, { size: 10, color: 'rgba(147,166,192,.9)' });
      NET.stack(ctx, 16, 28, sw, h - 56, LAYERS.map(function (L, i) {
        return {
          name: api.pick(L) + ' (' + L.n + ')', color: L.col,
          active: i === step, sub: L.hdr ? '+' + L.hdr + 'B' : '—'
        };
      }), { size: 10.5 });

      // شريط الإطار: عرض كل مقطع بنسبة بايتاته من أكبر حجم ممكن (260 بايت)
      var bx = sw + 44, bw = w - bx - 18, by = h * 0.30, bh = 34;
      var segs = segments();
      var total = 0; segs.forEach(function (s) { total += s.bytes; });
      var scale = bw / 260;
      var x = bx;
      segs.forEach(function (s) {
        var ww = Math.max(12, s.bytes * scale);
        ctx.fillStyle = s.col + '33'; ctx.strokeStyle = s.col; ctx.lineWidth = 1.3;
        NET.rr(ctx, x, by, ww, bh, 3); ctx.fill(); ctx.stroke();
        if (ww > 26) NET.text(ctx, s.name, x + ww / 2, by + bh / 2 + 4, { size: 9.5, align: 'center', color: s.col, mono: true });
        x += ww + 2;
      });
      // سهم الاتجاه: الباكيت بينزل ناحية السلك
      NET.arrow(ctx, bx, by + bh + 18, bx + 40, by + bh + 18, { color: 'rgba(55,214,194,.8)' });
      NET.text(ctx, api.t('نزول التغليف ← السلك', 'encapsulation down to the wire'), bx + 48, by + bh + 22, { size: 10, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, total + ' B', bx + bw, by - 8, { size: 12, align: 'right', color: '#e8f0fa', mono: true });

      mTotal.set(String(total));
      mHdr.set(String(hdrBytes()));
      mOver.set(((hdrBytes() / total) * 100).toFixed(0));
      fld.set(fieldsFor(step), api.t('هيدر الطبقة الحالية', 'current layer header') + ' — ' +
        (LAYERS[step] ? LAYERS[step].n + ' ' + api.pick(LAYERS[step]) : api.t('لسه ما اتبعتش', 'not sent yet')));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Payload size' }, min: 20, max: 1400, step: 20, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت الطلب', en: 'Send the request' },
      onclick: function () { step = 0; playing = true; acc = 0; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'خطوة واحدة', en: 'One layer down' }, ghost: true,
      onclick: function () { playing = false; step = Math.min(LAYERS.length - 1, step + 1); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل طبقة بتضيف مظروفها ومش بتقرا اللي جوّه. الطلب 120 بايت بيطلع 199 بايت، واللي بيحدد كفاءة الخط هو نسبة الهيدر للحمولة.',
      '<b>Takeaway:</b> Each layer adds its own envelope and never reads inside. A 120-byte request leaves as 199 bytes, and the header-to-payload ratio is what decides how much of the link carries real data.'));

    // حركة تلقائية: كل 0.6 ثانية طبقة تنزل، وبعد آخر طبقة تقف.
    api.anim(function (dt) {
      if (playing) {
        acc += dt;
        if (acc > 0.6) { acc = 0; step++; if (step >= LAYERS.length) { step = LAYERS.length - 1; playing = false; } draw(); }
      }
    });
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'osi-vs-tcpip', num: 2, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h6v4H4zM4 14h6v4H4zM14 4h6v7h-6zM14 15h6v5h-6z"/><path d="M10 8h4M10 16h4" opacity=".5"/></svg>',
  title: { ar: 'سبع طبقات ولا أربع؟ نفس الكلام بأسماء مختلفة', en: 'Seven layers or four? The same thing, renamed' },
  subtitle: { ar: 'OSI مقابل TCP/IP', en: 'OSI vs the TCP/IP model' },
  card: { ar: 'نموذج OSI سبع طبقات للتدريس، ونموذج TCP/IP أربع طبقات للتنفيذ. اختار بروتوكول وشوف هو بيقعد فين في الاتنين.', en: 'OSI has seven layers for teaching, TCP/IP has four for building. Pick a protocol and see where it sits in both.' },
  fact: {
    ar: 'نموذج TCP/IP (RFC 1122) بيجمع طبقات OSI الثلاث العليا في «التطبيقات»، والاثنتين السفليتين في «الوصول للشبكة» — يعني 7 = 4 + 3 مطوية. الفرق مش شكلي: OSI بيحدد خدمة كل طبقة نظريًا، وTCP/IP بيوصف اللي اتنفّذ فعلاً. عشان كده مفيش بروتوكول «جلسة» حقيقي في TCP/IP: الجلسة بتتعمل في التطبيق نفسه (مثلًا HTTP keep-alive أو TLS session).',
    en: 'The TCP/IP model (RFC 1122) folds the top three OSI layers into Application and the bottom two into Link, so seven layers become four. The difference is not cosmetic: OSI defines what each layer should offer, while TCP/IP describes what was actually built. That is why TCP/IP has no real session protocol: sessions live in the application, as HTTP keep-alive or a TLS session does.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار TLS وشوفه بيقع فين — في OSI هو طبقة تقديم/جلسة، وفي TCP/IP جزء من التطبيقات.',
    en: '<b>Try this:</b> pick TLS and see where it lands: presentation/session in OSI, part of the application in TCP/IP.'
  },
  schematic: true,
  source: { label: 'RFC 1122 §1.1.3 (layering), RFC 9293', url: 'https://en.wikipedia.org/wiki/Internet_protocol_suite' },

  init: function (api) {
    var st = api.stage({ ratio: 0.56 });
    // كل بروتوكول: طبقات OSI اللي بيلمسها (أرقام 1..7)، والطبقة المقابلة في TCP/IP.
    var PROTOS = {
      http: { name: 'HTTP', osi: [7], tcpip: 0, note: { ar: 'طلب/رد نصي فوق TCP', en: 'text request/response over TCP' } },
      tls: { name: 'TLS', osi: [6, 5], tcpip: 0, note: { ar: 'تشفير وجلسة — نظريًا 6 و5', en: 'encryption and session — layers 6 and 5 in theory' } },
      tcp: { name: 'TCP', osi: [4], tcpip: 1, note: { ar: 'منافذ، تسلسل، إعادة إرسال', en: 'ports, sequencing, retransmission' } },
      udp: { name: 'UDP', osi: [4], tcpip: 1, note: { ar: 'نفس الطبقة، بدون ضمانات', en: 'same layer, no guarantees' } },
      ip: { name: 'IPv4', osi: [3], tcpip: 2, note: { ar: 'عنونة وتوجيه بين الشبكات', en: 'addressing and routing between networks' } },
      arp: { name: 'ARP', osi: [3, 2], tcpip: 2, note: { ar: 'بيربط IP بـ MAC — بين 3 و2', en: 'binds IP to MAC — between layers 3 and 2' } },
      eth: { name: 'Ethernet', osi: [2, 1], tcpip: 3, note: { ar: 'إطار + إشارة على السلك', en: 'frame plus the signal on the wire' } }
    };
    var OSI = [
      { n: 7, ar: 'التطبيقات', en: 'Application' }, { n: 6, ar: 'التقديم', en: 'Presentation' },
      { n: 5, ar: 'الجلسة', en: 'Session' }, { n: 4, ar: 'النقل', en: 'Transport' },
      { n: 3, ar: 'الشابكة', en: 'Network' }, { n: 2, ar: 'ربط البيانات', en: 'Data link' },
      { n: 1, ar: 'الفيزيائية', en: 'Physical' }
    ];
    var TCPIP = [
      { ar: 'التطبيقات', en: 'Application', osi: [7, 6, 5] },
      { ar: 'النقل', en: 'Transport', osi: [4] },
      { ar: 'الإنترنت', en: 'Internet', osi: [3] },
      { ar: 'الوصول للشبكة', en: 'Link', osi: [2, 1] }
    ];
    var cur = 'tcp';
    var mMap = api.metric({ label: { ar: 'طبقات OSI', en: 'OSI layers' } });
    var mPdu = api.metric({ label: { ar: 'وحدة البيانات', en: 'PDU' }, unit: '' });
    var mTcp = api.metric({ label: { ar: 'طبقة TCP/IP', en: 'TCP/IP layer' } });
    var fld = api.fields();

    function pduFor(osiN) {
      return osiN >= 5 ? api.t('بيانات', 'data') : osiN === 4 ? api.t('مقطع', 'segment') :
        osiN === 3 ? api.t('باكيت', 'packet') : osiN === 2 ? api.t('إطار', 'frame') : api.t('بتات', 'bits');
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var P = PROTOS[cur];
      var colW = Math.min(250, (w - 90) / 2);
      var x1 = 24, x2 = w - 24 - colW;

      NET.text(ctx, 'OSI · 7', x1 + colW / 2, 20, { size: 11, align: 'center', color: '#37d6c2', weight: 800 });
      NET.text(ctx, 'TCP/IP · 4', x2 + colW / 2, 20, { size: 11, align: 'center', color: '#f7b23f', weight: 800 });

      var top = 30, avail = h - 60;
      var lh = (avail - 4 * 6) / 7;
      OSI.forEach(function (L, i) {
        var y = top + i * (lh + 6);
        var on = P.osi.indexOf(L.n) >= 0;
        ctx.fillStyle = on ? 'rgba(55,214,194,.20)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? '#37d6c2' : 'rgba(120,160,200,.24)';
        ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, x1, y, colW, lh, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, L.n + ' ' + api.pick(L), x1 + 10, y + lh / 2 + 4, { size: 10.5, color: on ? '#37d6c2' : 'rgba(200,215,235,.85)' });
        if (on) NET.text(ctx, pduFor(L.n), x1 + colW - 8, y + lh / 2 + 4, { size: 9, align: 'right', color: 'rgba(55,214,194,.9)' });
      });

      // العمود المقابل: كل طبقة TCP/IP بتغطي مجموعة طبقات OSI
      var lh2 = (avail - 3 * 8) / 4;
      TCPIP.forEach(function (L, i) {
        var y = top + i * (lh2 + 8);
        var on = L.osi.indexOf(P.osi[0]) >= 0 || L.osi.some(function (n) { return P.osi.indexOf(n) >= 0; });
        ctx.fillStyle = on ? 'rgba(247,178,63,.18)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? '#f7b23f' : 'rgba(120,160,200,.24)';
        ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, x2, y, colW, lh2, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, api.pick(L), x2 + 10, y + lh2 / 2 + 4, { size: 10.5, color: on ? '#f7b23f' : 'rgba(200,215,235,.85)' });
        // خط توصيل بين الطبقة المختارة والطبقة المقابلة
        if (on) {
          var osiIdx = 7 - P.osi[0];
          var yA = top + osiIdx * (lh + 6) + lh / 2;
          var yB = y + lh2 / 2;
          NET.arrow(ctx, x1 + colW + 6, yA, x2 - 6, yB, { color: 'rgba(247,178,63,.55)', dash: [3, 3], width: 1.2, head: 5 });
        }
      });

      var P2 = P;
      mMap.set(String(P2.osi.length));
      mPdu.set(pduFor(P2.osi[0]));
      mTcp.set(String(P2.tcpip + 1));
      fld.set([
        { k: api.t('البروتوكول', 'protocol'), v: P2.name },
        { k: 'OSI', v: P2.osi.join(' + ') },
        { k: 'TCP/IP', v: String(P2.tcpip + 1) + ' ' + api.pick(TCPIP[P2.tcpip]) },
        { k: api.t('الشرح', 'what it does'), v: api.pick(P2.note) }
      ], api.t('مكان البروتوكول', 'where the protocol sits'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'البروتوكول', en: 'Protocol' },
      options: [
        { value: 'http', label: { ar: 'HTTP', en: 'HTTP' } },
        { value: 'tls', label: { ar: 'TLS', en: 'TLS' } },
        { value: 'tcp', label: { ar: 'TCP', en: 'TCP' } },
        { value: 'udp', label: { ar: 'UDP', en: 'UDP' } },
        { value: 'ip', label: { ar: 'IPv4', en: 'IPv4' } },
        { value: 'arp', label: { ar: 'ARP', en: 'ARP' } },
        { value: 'eth', label: { ar: 'إيثرنت', en: 'Ethernet' } }
      ],
      value: cur, onchange: function (v) { cur = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السبع طبقات تفصيل تعليمي، والأربع تنفيذ حقيقي. اللي بيهمك عمليًا: مين بيشوف إيه — التطبيق شايف البيانات، TCP شايف المنافذ، IP شايف العناوين، وإيثرنت شايف MAC.',
      '<b>Takeaway:</b> The seven layers are a teaching breakdown; the four are what actually ships. What matters in practice is who sees what: the app sees data, TCP sees ports, IP sees addresses, Ethernet sees MACs.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'header-overhead', num: 3, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="2.5" y="7" width="5" height="10" rx="1"/><rect x="8" y="7" width="4" height="10" rx="1"/><rect x="12.5" y="7" width="4" height="10" rx="1"/><rect x="17" y="7" width="4.5" height="10" rx="1" opacity=".55"/></svg>',
  title: { ar: 'كام بايت من كل بايت بتشيله فاضي؟', en: 'How many of your bytes are just headers?' },
  subtitle: { ar: 'حساب نسبة الهيدر', en: 'Header overhead arithmetic' },
  card: { ar: '58 بايت هيدرات حوالين كل حزمة صغيرة: 18 إيثرنت + 20 IP + 20 TCP. لو الحمولة 100 بايت، أكتر من ثلث اللي على السلك كلام إداري.', en: '58 bytes of headers around every small packet: 18 Ethernet, 20 IP, 20 TCP. With a 100-byte payload, more than a third of the wire is paperwork.' },
  fact: {
    ar: 'إطار إيثرنت II بيضيف 14 بايت هيدر + 4 بايت FCS، وIPv4 بيضيف 20 بايت على الأقل (لحد 60 مع الخيارات)، وTCP بيضيف 20 بايت على الأقل (لحد 60)، وUDP بيضيف 8 بس. يعني حزمة TCP صغيرة = 58 بايت هيدر. وأصغر إطار إيثرنت مسموح 64 بايت (حمولة 46)، فكل حزمة أقل من 46 بايت بتتحشى (padding) لـ64.',
    en: 'An Ethernet II frame adds a 14-byte header plus a 4-byte FCS, IPv4 adds at least 20 bytes (up to 60 with options), and TCP adds at least 20 (up to 60) while UDP adds only 8. So a small TCP packet carries 58 bytes of header. The smallest legal Ethernet frame is 64 bytes (46 of payload), so any frame with less than 46 bytes of payload is padded up to 64.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> نزّل الحمولة لـ20 بايت — الحزمة بتتحشى لـ64، والهيدر بيبقى أكتر من 70% من الإطار.',
    en: '<b>Try this:</b> drag the payload down to 20 bytes: the frame pads to 64 and headers end up more than 70% of it.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3 frame format, RFC 791, RFC 9293, RFC 768', url: 'https://en.wikipedia.org/wiki/Ethernet_frame' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var payload = 200, proto = 'tcp', vlan = false;
    // ثوابت الحجوم من المعايير: إيثرنت 14+FCS 4، VLAN tag 4، IPv4 20، TCP 20، UDP 8.
    var ETH = 14, FCS = 4, VLAN = 4, IP = 20, TCP = 20, UDP = 8, MINFRAME = 64;

    var mFrame = api.metric({ label: { ar: 'حجم الإطار', en: 'Frame size' }, unit: 'B' });
    var mOver = api.metric({ label: { ar: 'نسبة الهيدر', en: 'Overhead' }, unit: '%' });
    var mEff = api.metric({ label: { ar: 'الكفاءة', en: 'Efficiency' }, unit: '%' });
    var mPerMB = api.metric({ label: { ar: 'حزم لـ1 ميجا بيانات', en: 'Frames per MB' } });
    var fld = api.fields();

    function calc() {
      var t = proto === 'tcp' ? TCP : UDP;
      var hdr = ETH + FCS + (vlan ? VLAN : 0) + IP + t;
      var body = payload + hdr;
      var padded = Math.max(MINFRAME, body);
      return { hdr: hdr, body: body, frame: padded, pad: padded - body, l4: t };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var barY = h * 0.26, barH = 46, x0 = 22, x1 = w - 22;
      // المقياس: الإطار الحالي بياخد أغلب العرض، مع هامش للنمو
      var scale = (x1 - x0) / Math.max(400, c.frame * 1.25);

      // مقاطع الإطار: هيدر إيثرنت، VLAN، IP، L4، حمولة، FCS، وحشوة
      var segs = [];
      segs.push({ n: 'Eth', b: ETH, c: '#9a8cf8' });
      if (vlan) segs.push({ n: 'VLAN', b: VLAN, c: '#7ed0ff' });
      segs.push({ n: 'IPv4', b: IP, c: '#f7b23f' });
      segs.push({ n: proto === 'tcp' ? 'TCP' : 'UDP', b: c.l4, c: '#ef6472' });
      segs.push({ n: api.t('حمولة', 'payload'), b: payload, c: '#37d6c2' });
      if (c.pad) segs.push({ n: api.t('حشوة', 'pad'), b: c.pad, c: 'rgba(120,160,200,.55)' });
      segs.push({ n: 'FCS', b: FCS, c: '#5bd97a' });

      var x = x0;
      segs.forEach(function (s) {
        var ww = Math.max(6, s.b * scale);
        ctx.fillStyle = s.c + '33'; ctx.strokeStyle = s.c; ctx.lineWidth = 1.2;
        NET.rr(ctx, x, barY, ww, barH, 3); ctx.fill(); ctx.stroke();
        if (ww > 24) NET.text(ctx, s.n, x + ww / 2, barY + barH / 2 + 4, { size: 9.5, align: 'center', color: s.c, mono: true });
        if (ww > 40) NET.text(ctx, s.b + 'B', x + ww / 2, barY + barH + 14, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
        x += ww + 1.5;
      });

      // خط 64 بايت: الحد الأدنى القانوني للإطار
      var mx = x0 + MINFRAME * scale;
      ctx.save(); ctx.setLineDash([4, 3]); ctx.strokeStyle = 'rgba(232,240,250,.45)';
      ctx.beginPath(); ctx.moveTo(mx, barY - 14); ctx.lineTo(mx, barY + barH + 6); ctx.stroke(); ctx.restore();
      NET.text(ctx, api.t('64 بايت: أقل إطار مسموح', '64 B: smallest legal frame'), mx + 5, barY - 16, { size: 9, color: 'rgba(232,240,250,.55)' });

      // شريط الكفاءة: حمولة مقابل هيدر
      var ey = h * 0.70, ew = w - 44;
      ctx.fillStyle = 'rgba(55,214,194,.28)';
      NET.rr(ctx, x0, ey, ew * (payload / c.frame), 14, 3); ctx.fill();
      ctx.fillStyle = 'rgba(239,100,114,.30)';
      NET.rr(ctx, x0 + ew * (payload / c.frame), ey, ew * (1 - payload / c.frame), 14, 3); ctx.fill();
      NET.text(ctx, api.t('الحمولة', 'payload') + ' ' + payload + ' B', x0 + 4, ey + 30, { size: 9.5, color: '#37d6c2' });
      NET.text(ctx, api.t('الهيدر', 'headers') + ' ' + c.hdr + ' B', x1, ey + 30, { size: 9.5, color: '#ef6472', align: 'right' });

      mFrame.set(String(c.frame));
      mOver.set(((1 - payload / c.frame) * 100).toFixed(0));
      mEff.set(((payload / c.frame) * 100).toFixed(0));
      mPerMB.set(Math.ceil(1048576 / payload).toLocaleString('en-US'));
      fld.set([
        { k: 'Ethernet', v: ETH + ' B' },
        { k: 'VLAN 802.1Q', v: vlan ? VLAN + ' B' : api.t('مقفول', 'off') },
        { k: 'IPv4', v: IP + ' B' },
        { k: proto === 'tcp' ? 'TCP' : 'UDP', v: c.l4 + ' B' },
        { k: api.t('الحشوة', 'padding'), v: c.pad + ' B' },
        { k: api.t('الإجمالي', 'total'), v: c.frame + ' B' }
      ], api.t('حقول الإطار', 'frame fields'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'حجم الحمولة', en: 'Payload' }, min: 20, max: 1460, step: 20, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'بروتوكول النقل', en: 'Transport' },
      options: [{ value: 'tcp', label: { ar: 'TCP (20B)', en: 'TCP (20B)' } }, { value: 'udp', label: { ar: 'UDP (8B)', en: 'UDP (8B)' } }],
      value: 'tcp', onchange: function (v) { proto = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'وسم VLAN', en: 'VLAN tag' }, value: false,
      onLabel: { ar: '+4 بايت', en: '+4 bytes' }, offLabel: { ar: 'بدون', en: 'none' },
      onchange: function (v) { vlan = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الهيدر ثابت والحمولة بتتغيّر، فنسبة الفقد ثابتة في البايت لكن بتكبر مع الحزم الصغيرة. عشان كده الألعاب بتجمع حركات كثيرة في حزمة واحدة، وTCP بلمّ الـACKs.',
      '<b>Takeaway:</b> Headers are fixed while payload varies, so the loss is a constant number of bytes that hurts more as packets shrink. That is why games batch small updates and TCP piggybacks acknowledgements.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'mtu-frag', num: 4, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h7v8H3zM12 8h9M12 12h9M12 16h6" opacity=".9"/><path d="M10 12h2" /></svg>',
  title: { ar: 'لما الباكيت أكبر من الخط بيتقطّع', en: 'When the packet outgrows the link, it breaks up' },
  subtitle: { ar: 'MTU وتقطيع IPv4', en: 'MTU and IPv4 fragmentation' },
  card: { ar: 'كل وصلة ليها حد أقصى لحجم الحمولة (MTU = 1500 في إيثرنت). الباكيت الأكبر بيتقسّم لقطع كل واحدة ليها إزاحة وعلامة «فيه كمان».', en: 'Every link has a maximum payload size (MTU 1500 on Ethernet). A bigger packet is split into pieces, each with an offset and a more-fragments flag.' },
  fact: {
    ar: 'الـMTU في إيثرنت 1500 بايت، وده معناه أقصى حمولة IP في الإطار = 1500 − 20 (هيدر IP) = 1480 بايت. أي باكيت أكبر بيتقسّم عند الراوتر: كل قطعة بتشيل هيدر IP كامل (20 بايت)، وإزاحتها بتبقى بوحدات 8 بايت، وعلامة MF بتفضل 1 في كل القطع إلا الأخيرة. الحمولة 3000 بايت بتطلع 3 قطع: 1480 + 1480 + 40، وإجمالي الهيدرات بيزيد 40 بايت. لو DF متظبّط، الراوتر بيرفض ويبعت ICMP «Fragmentation Needed» (النوع 3 كود 4).',
    en: 'Ethernet MTU is 1500 bytes, so the largest IP payload per frame is 1500 minus the 20-byte header, or 1480. Anything larger is split at a router: each fragment carries a full 20-byte IP header, its offset is counted in 8-byte units, and the MF flag stays set on all but the last. A 3000-byte payload becomes three fragments of 1480, 1480 and 40, adding 40 bytes of extra headers. With DF set, the router drops it and returns ICMP Fragmentation Needed (type 3, code 4).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ظبّط DF وشوف الراوتر بيرفض، وبعدين صغّر الـMTU لـ576 (الحد الأدنى في IPv4).',
    en: '<b>Try this:</b> turn DF on and watch the router refuse, then drop the MTU to 576, the IPv4 minimum.'
  },
  schematic: true,
  source: { label: 'RFC 791 §3.2 (fragmentation), RFC 1191 (PMTUD), RFC 8200 §5 (IPv6)', url: 'https://en.wikipedia.org/wiki/IP_fragmentation' },

  init: function (api) {
    var st = api.stage({ ratio: 0.56 });
    var payload = 3000, mtu = 1500, df = false;
    var IPH = 20;

    var mFrag = api.metric({ label: { ar: 'عدد القطع', en: 'Fragments' } });
    var mOver = api.metric({ label: { ar: 'هيدرات زايدة', en: 'Extra headers' }, unit: 'B' });
    var mLoss = api.metric({ label: { ar: 'لو ضاعت قطعة', en: 'If one is lost' }, unit: '%' });
    var mOff = api.metric({ label: { ar: 'آخر إزاحة', en: 'Last offset' }, unit: '×8' });
    var fld = api.fields();

    function plan() {
      var maxData = mtu - IPH;
      if (payload <= maxData) return { frags: [{ off: 0, len: payload, mf: false }], extra: 0, rejected: false };
      if (df) return { frags: [], extra: 0, rejected: true };
      var out = [], off = 0, left = payload;
      while (left > 0) {
        var len = Math.min(maxData, left);
        // الإزاحة لازم تكون من مضاعفات 8 بايت: نقصّ لأقرب مضاعف
        len = Math.floor(len / 8) * 8;
        out.push({ off: off, len: len, mf: left - len > 0 });
        off += len / 8; left -= len;
      }
      return { frags: out, extra: (out.length - 1) * IPH, rejected: false };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var p = plan();

      // الرابط: سحابة الراوتر في النص، وداخلها حد الـMTU
      var x0 = 20, x1 = w - 20;
      NET.text(ctx, api.t('المرسل', 'sender'), x0 + 10, 20, { size: 10, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, api.t('الراوتر (MTU ' + mtu + ')', 'router (MTU ' + mtu + ')'), w / 2, 20, { size: 10, align: 'center', color: '#f7b23f' });
      NET.text(ctx, api.t('المستقبل', 'receiver'), x1 - 10, 20, { size: 10, align: 'right', color: 'rgba(147,166,192,.9)' });

      // الباكيت الأصلي
      var by = 40, bh = 30, bw = x1 - x0;
      var scale = bw / Math.max(payload, mtu);
      ctx.fillStyle = 'rgba(247,178,63,.22)'; ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 1.3;
      NET.rr(ctx, x0, by, bw, bh, 3); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('باكيت واحد', 'one packet') + ': ' + payload + ' B', x0 + 8, by + bh / 2 + 4, { size: 10.5, color: '#f7b23f' });

      if (p.rejected) {
        NET.text(ctx, api.t('DF متظبّط → الراوتر رفض', 'DF set → router dropped it'), w / 2, h * 0.55, { size: 13, align: 'center', color: '#ef6472' });
        NET.text(ctx, 'ICMP type 3 code 4 · ' + api.t('«التقطيع مطلوب»', '"fragmentation needed"'), w / 2, h * 0.55 + 20, { size: 11, align: 'center', color: 'rgba(239,100,114,.85)' });
        mFrag.set('0'); mOver.set('—'); mLoss.set('100'); mOff.set('—');
        fld.set([
          { k: 'DF', v: '1' }, { k: 'MTU', v: mtu + ' B' },
          { k: api.t('النتيجة', 'result'), v: 'ICMP 3/4' }
        ], api.t('رفض', 'refused'));
      } else {
        // القطع تحت بعضها، وكل واحدة بحجمها
        var y = by + bh + 34;
        var perRow = p.frags.length;
        var rowH = Math.min(26, (h - y - 30) / Math.max(1, perRow));
        p.frags.forEach(function (f, i) {
          var yy = y + i * (rowH + 5);
          var ww = Math.max(14, f.len * scale);
          ctx.fillStyle = 'rgba(55,214,194,.20)'; ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.2;
          NET.rr(ctx, x0, yy, ww + 20, rowH, 3); ctx.fill(); ctx.stroke();
          NET.text(ctx, '#' + (i + 1), x0 + 6, yy + rowH / 2 + 3.5, { size: 9, color: '#37d6c2', mono: true });
          NET.text(ctx, f.len + ' B', x0 + ww + 12, yy + rowH / 2 + 3.5, { size: 9, align: 'right', color: 'rgba(200,215,235,.9)', mono: true });
          NET.text(ctx, 'off=' + f.off + ' MF=' + (f.mf ? 1 : 0), x0 + ww + 24, yy + rowH / 2 + 3.5, { size: 8.5, color: 'rgba(147,166,192,.85)', mono: true });
        });
        mFrag.set(String(p.frags.length));
        mOver.set(String(p.extra));
        // لو ضاعت قطعة واحدة من N، الباكيت كله بيضيع
        mLoss.set(p.frags.length > 1 ? (100 / p.frags.length).toFixed(0) : '0');
        mOff.set(String(p.frags.length ? p.frags[p.frags.length - 1].off : 0));
        fld.set(p.frags.slice(0, 3).map(function (f, i) {
          return { k: '#' + (i + 1), v: 'len=' + f.len + ' off=' + f.off + ' MF=' + (f.mf ? 1 : 0) };
        }).concat([{ k: api.t('إجمالي', 'total'), v: (payload + p.extra) + ' B' }]), api.t('حقول القطع', 'fragment fields'));
      }
    }

    api.ui.slider(api.panel, {
      label: { ar: 'حمولة IP', en: 'IP payload' }, min: 200, max: 6000, step: 100, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'أقصى حجم نقل', en: 'Link MTU' },
      options: [{ value: 1500, label: { ar: '1500 إيثرنت', en: '1500 Ethernet' } }, { value: 576, label: { ar: '576 حد أدنى', en: '576 minimum' } }, { value: 9000, label: { ar: '9000 جامبو', en: '9000 jumbo' } }],
      value: 1500, onchange: function (v) { mtu = Number(v); draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'علامة DF', en: 'DF bit' }, value: false,
      onLabel: { ar: 'ممنوع التقطيع', en: 'do not fragment' }, offLabel: { ar: 'مسموح', en: 'allowed' },
      onchange: function (v) { df = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التقطيع بيزوّد الهيدرات وبيخلّي فقدان قطعة واحدة = فقدان الباكيت كله. عشان كده بنستخدم PMTUD (اكتشاف حجم المسار) و MSS clamping بدل التقطيع.',
      '<b>Takeaway:</b> Fragmentation adds headers and makes one lost fragment lose the whole datagram. That is why networks use path MTU discovery and MSS clamping instead of fragmenting.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'bdp', num: 5, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h4l2 8h6l2-8h4"/><path d="M7 12h10" opacity=".5"/></svg>',
  title: { ar: 'الخط السريع مش سريع لو الأنبوب فاضي', en: 'A fast link is not fast when the pipe is empty' },
  subtitle: { ar: 'حاصل ضرب السعة × الزمن', en: 'Bandwidth-delay product' },
  card: { ar: 'خط 1 جيجابت بزمن 100 مللي بيشيل 12.5 ميجابايت «في الهوا». لو نافذة TCP أصغر من كده، الخط مش هيتملي أبدًا.', en: 'A 1 Gbps link with 100 ms of round trip holds 12.5 MB in flight. If the TCP window is smaller than that, the link never fills.' },
  fact: {
    ar: 'حاصل ضرب السعة × الزمن (BDP) = السعة × زمن الذهاب والعودة. مثال: 1 جيجابت/ث × 100 مللي = 12.5 ميجابايت، وده حجم البيانات اللي لازم تكون «على الطريق» عشان الخط يشتغل بكامل سرعته. لو النافذة 64 كيلوبايت بس (الحجم القديم بدون window scaling)، أقصى سرعة = 64 كيلوبايت ÷ 0.1 ثانية = 5.2 ميجابت/ث — يعني 0.5% من الخط. عشان كده خيار window scaling في RFC 1323 ضروري على المسافات الطويلة.',
    en: 'The bandwidth-delay product is capacity times round-trip time. A 1 Gbps link with 100 ms of RTT holds 12.5 MB, and that is how much data must be in flight for the link to run at full speed. With a 64 KB window (the pre-scaling maximum), the ceiling is 64 KB divided by 0.1 s, or 5.2 Mbps — half a percent of the link. That is why RFC 1323 window scaling matters on long paths.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي النافذة 64 كيلوبايت وزوّد الـRTT — السرعة الفعلية بتنزل، والخط نفسه لسه فاضي.',
    en: '<b>Try this:</b> keep the window at 64 KB and raise the RTT: the achieved rate collapses while the link itself sits idle.'
  },
  schematic: true,
  source: { label: 'RFC 1323 / RFC 7323 (window scaling), RFC 9293', url: 'https://en.wikipedia.org/wiki/Bandwidth-delay_product' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var mbps = 1000, rtt = 100, winKB = 64;

    var mBdp = api.metric({ label: { ar: 'حاصل الضرب', en: 'BDP' }, unit: 'MB' });
    var mRate = api.metric({ label: { ar: 'أقصى سرعة للنافذة', en: 'Window ceiling' }, unit: 'Mbps' });
    var mFill = api.metric({ label: { ar: 'امتلاء الأنبوب', en: 'Pipe filled' }, unit: '%' });
    var mPkts = api.metric({ label: { ar: 'بايتات في الهوا', en: 'Bytes in flight' }, unit: 'KB' });
    var fld = api.fields();

    function calc() {
      var bdpB = (mbps * 1e6 / 8) * (rtt / 1000);     // بايت
      var winB = winKB * 1024;
      var ceilMbps = (winB * 8) / (rtt / 1000) / 1e6;  // سقف النافذة
      var fill = Math.min(1, winB / bdpB);
      return { bdpB: bdpB, winB: winB, ceil: ceilMbps, fill: fill, inFlight: Math.min(winB, bdpB) };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 44, x1 = w - 44, py = h * 0.42, ph = 46;

      NET.dev(ctx, x0 - 8, py + ph / 2, 'host', { label: api.t('مرسل', 'sender'), color: '#37d6c2', r: 13 });
      NET.dev(ctx, x1 + 8, py + ph / 2, 'host', { label: api.t('مستقبل', 'receiver'), color: '#f7b23f', r: 13 });

      // الأنبوب: طوله ثابت، وامتلاؤه بنسبة النافذة إلى BDP
      ctx.fillStyle = 'rgba(12,22,36,.95)';
      NET.rr(ctx, x0 + 18, py, x1 - x0 - 36, ph, ph / 2); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.35)'; ctx.lineWidth = 1.2; ctx.stroke();

      var iw = (x1 - x0 - 36) * c.fill;
      var g = ctx.createLinearGradient(x0 + 18, 0, x0 + 18 + iw, 0);
      g.addColorStop(0, 'rgba(55,214,194,.55)'); g.addColorStop(1, 'rgba(55,214,194,.15)');
      ctx.fillStyle = g;
      NET.rr(ctx, x0 + 18, py + 3, Math.max(2, iw), ph - 6, (ph - 6) / 2); ctx.fill();

      // باكيتات في الهوا: عددها = بايتات الهوا ÷ 1460 (حجم مقطع TCP نموذجي)
      var n = Math.max(1, Math.round(c.inFlight / 1460));
      var shown = Math.min(26, n);
      for (var i = 0; i < shown; i++) {
        var px = x0 + 26 + (iw - 8) * (i / Math.max(1, shown - 1));
        NET.pkt(ctx, px, py + ph / 2, '▪', { color: 'rgba(55,214,194,.95)', w: 12, h: 12, glow: false });
      }

      NET.text(ctx, api.t('سعة الخط', 'link capacity') + ': ' + mbps + ' Mbps', x0 + 44, py - 12, { size: 10, color: 'rgba(147,166,192,.95)' });
      NET.text(ctx, 'RTT ' + rtt + ' ms', x1 - 18, py - 10, { size: 10, align: 'right', color: 'rgba(147,166,192,.95)' });
      NET.text(ctx, api.t('الأنبوب يسع', 'the pipe holds') + ' ' + (c.bdpB / 1048576).toFixed(2) + ' MB',
        w / 2, py + ph + 24, { size: 11, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, api.t('النافذة', 'window') + ' ' + winKB + ' KB → ' + api.t('امتلاء', 'filled') + ' ' + (c.fill * 100).toFixed(0) + '%',
        w / 2, py + ph + 42, { size: 10.5, align: 'center', color: c.fill > 0.95 ? '#5bd97a' : '#f7b23f' });
      NET.text(ctx, api.t('حزم في الهوا', 'packets in flight') + ': ' + n, w / 2, py - 30, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mBdp.set((c.bdpB / 1048576).toFixed(2));
      mRate.set(c.ceil.toFixed(1));
      mFill.set((c.fill * 100).toFixed(0));
      mPkts.set((c.inFlight / 1024).toFixed(0));
      fld.set([
        { k: api.t('السعة', 'capacity'), v: mbps + ' Mbps' },
        { k: 'RTT', v: rtt + ' ms' },
        { k: 'BDP', v: (c.bdpB / 1024).toFixed(0) + ' KB' },
        { k: api.t('النافذة', 'window'), v: winKB + ' KB' },
        { k: api.t('السقف', 'ceiling'), v: c.ceil.toFixed(1) + ' Mbps' }
      ], api.t('حساب الأنبوب', 'pipe arithmetic'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'سعة الخط', en: 'Link capacity' }, min: 10, max: 10000, step: 10, value: mbps,
      format: function (v) { return v >= 1000 ? (v / 1000).toFixed(0) + ' Gbps' : v + ' Mbps'; },
      oninput: function (v) { mbps = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'زمن الذهاب والعودة', en: 'Round-trip time' }, min: 1, max: 300, step: 1, value: rtt,
      format: function (v) { return v + ' ms'; }, oninput: function (v) { rtt = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نافذة TCP', en: 'TCP window' }, min: 16, max: 4096, step: 16, value: winKB,
      format: function (v) { return v >= 1024 ? (v / 1024).toFixed(0) + ' MB' : v + ' KB'; },
      oninput: function (v) { winKB = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرعة الحقيقية = النافذة ÷ RTT، والخط بيسع BDP بايت. عشان تستفيد من خط سريع بعيد، النافذة لازم تكون أكبر من حاصل الضرب — وإلا الخط بيفضل فاضي.',
      '<b>Takeaway:</b> Achieved rate is window divided by RTT, and the pipe holds BDP bytes. To use a fast long link, the window must exceed the product, or the link stays empty.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'circuit-vs-packet', num: 6, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7h18M3 12h18M3 17h18" opacity=".35"/><rect x="4" y="5.5" width="6" height="3" rx="1"/><rect x="12" y="10.5" width="4" height="3" rx="1"/><rect x="7" y="15.5" width="7" height="3" rx="1"/></svg>',
  title: { ar: 'خط محجوز ولا حزم بتتزاحم؟', en: 'A reserved line, or packets that share' },
  subtitle: { ar: 'تبديل الدوائر مقابل تبديل الحزم', en: 'Circuit vs packet switching' },
  card: { ar: 'الدائرة بتحجز مسار كامل حتى لو مش بتبعت، والحزم بتشارك نفس الخط — كفاءة أعلى وتأخير متغيّر.', en: 'A circuit reserves the whole path even while idle; packets share the same line, which is more efficient but adds variable delay.' },
  fact: {
    ar: 'في تبديل الدوائر (التليفون التقليدي) بتتحجز سعة ثابتة لكل مكالمة طول مدتها، فالسعة اللي مش مستخدمة بتضيع. في تبديل الحزم (الإنترنت) كل باكيت بياخد الخط لما يلاقيه فاضي، فالخط بيشتغل بكفاءة أعلى بكتير — بس التأخير بيبقى متغيّر لأن الباكيتات بتستنى في طابور. مثال: خط 100 ميجابت و3 مصادر، كل واحد بيبعت 20% من وقته. الدوائر: كل واحد بياخد 33.3 ميجابت ويستخدم 20% منها بس → 33% كفاءة. الحزم: الخط بيشتغل 60% من الوقت بدون حجز، والباقي فاضي لأي مصدر تاني.',
    en: 'Circuit switching (the old telephone network) reserves fixed capacity for the whole call, so unused capacity is wasted. Packet switching (the Internet) lets each packet take the line when it is free, so the line is used far more efficiently, at the cost of variable queueing delay. Take a 100 Mbps line and three sources each sending 20% of the time: circuits give each 33.3 Mbps that sits idle 80% of the time, for 33% utilisation; packets use the line 60% of the time with no reservation and leave the rest free for anyone else.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الدوائر والحزم بنفس عدد المصادر — الكفاءة والفقد بيختلفوا تمامًا.',
    en: '<b>Try this:</b> switch between circuit and packet with the same number of sources; utilisation and waste move completely differently.'
  },
  schematic: true,
  source: { label: 'Kurose & Ross, Computer Networking §1.3; RFC 791 (datagram model)', url: 'https://en.wikipedia.org/wiki/Packet_switching' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var mode = 'circuit', flows = 3, duty = 20;

    var mUtil = api.metric({ label: { ar: 'كفاءة الخط', en: 'Utilisation' }, unit: '%' });
    var mWaste = api.metric({ label: { ar: 'سعة ضايعة', en: 'Wasted' }, unit: '%' });
    var mEach = api.metric({ label: { ar: 'لكل مصدر', en: 'Per source' }, unit: 'Mbps' });
    var mQ = api.metric({ label: { ar: 'تأخير الطابور', en: 'Queueing' }, unit: 'ms' });
    var fld = api.fields();
    var CAP = 100; // ميجابت

    function calc() {
      if (mode === 'circuit') {
        var each = CAP / flows;
        // كل مصدر بيستخدم duty% من سعته المحجوزة
        var used = flows * each * (duty / 100);
        return { util: used / CAP, each: each, waste: 1 - used / CAP, q: 0 };
      }
      // الحزم: كل مصدر بيبعت بنسبة duty من سعته الكاملة، والخط بيشارك
      var demand = flows * CAP * (duty / 100);
      var util = Math.min(1, demand / CAP);
      var q = demand > CAP ? (demand - CAP) * 2 : 0; // تقدير: 2 مللي لكل ميجابت زيادة
      return { util: util, each: CAP * (duty / 100) * Math.min(1, CAP / Math.max(1, demand)), waste: 1 - util, q: q };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 24, x1 = w - 24, barY = h * 0.34, barH = 30;
      var laneH = Math.min(22, (h * 0.30) / Math.max(1, flows));

      NET.text(ctx, mode === 'circuit' ? api.t('دوائر محجوزة', 'reserved circuits') : api.t('حزم متشاركة', 'shared packets'),
        x0, 20, { size: 11, color: mode === 'circuit' ? '#9a8cf8' : '#37d6c2', weight: 800 });

      // لكل مصدر: شريط سعته، والمستخدم منه ملوّن
      for (var i = 0; i < flows; i++) {
        var y = barY + i * (laneH + 5);
        var full = mode === 'circuit' ? CAP / flows : CAP; // الدائرة بتحجز جزء، الحزم بتشوف الخط كله
        var wfull = (x1 - x0) * (full / CAP);
        ctx.fillStyle = 'rgba(12,22,36,.95)'; ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
        NET.rr(ctx, x0, y, wfull, laneH, 3); ctx.fill(); ctx.stroke();
        var used = wfull * (duty / 100);
        ctx.fillStyle = mode === 'circuit' ? 'rgba(154,140,248,.55)' : 'rgba(55,214,194,.5)';
        NET.rr(ctx, x0, y, Math.max(2, used), laneH, 3); ctx.fill();
        NET.text(ctx, api.t('مصدر', 'source') + ' ' + (i + 1), x0 + 6, y + laneH / 2 + 3.5, { size: 9.5, color: '#e8f0fa' });
        if (mode === 'circuit') {
          // الجزء المحجوز والغير مستخدم: بيتضحك عليه
          ctx.save(); ctx.setLineDash([3, 3]); ctx.strokeStyle = 'rgba(239,100,114,.5)';
          ctx.beginPath(); ctx.moveTo(x0 + used, y + laneH / 2); ctx.lineTo(x0 + wfull, y + laneH / 2); ctx.stroke(); ctx.restore();
        }
      }

      // الخط الكلي تحت
      var ly = barY + flows * (laneH + 5) + 14;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; ctx.strokeStyle = 'rgba(120,160,200,.3)';
      NET.rr(ctx, x0, ly, x1 - x0, 16, 3); ctx.fill(); ctx.stroke();
      ctx.fillStyle = 'rgba(55,214,194,.45)';
      NET.rr(ctx, x0, ly, (x1 - x0) * c.util, 16, 3); ctx.fill();
      NET.text(ctx, api.t('الخط 100 ميجابت', 'the 100 Mbps line'), x0 + 6, ly + 12, { size: 9, color: '#e8f0fa' });

      mUtil.set((c.util * 100).toFixed(0));
      mWaste.set((c.waste * 100).toFixed(0));
      mEach.set(c.each.toFixed(1));
      mQ.set(c.q.toFixed(1));
      fld.set([
        { k: api.t('النمط', 'mode'), v: mode === 'circuit' ? api.t('دائرة', 'circuit') : api.t('حزم', 'packet') },
        { k: api.t('المصادر', 'sources'), v: String(flows) },
        { k: api.t('نسبة الإرسال', 'duty cycle'), v: duty + '%' },
        { k: api.t('السعة', 'capacity'), v: CAP + ' Mbps' }
      ], api.t('معطيات', 'inputs'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'نمط التبديل', en: 'Switching mode' },
      options: [{ value: 'circuit', label: { ar: 'دوائر', en: 'Circuit' } }, { value: 'packet', label: { ar: 'حزم', en: 'Packet' } }],
      value: 'circuit', onchange: function (v) { mode = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد المصادر', en: 'Sources' }, min: 1, max: 5, step: 1, value: flows,
      oninput: function (v) { flows = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نسبة وقت الإرسال', en: 'Duty cycle' }, min: 5, max: 100, step: 5, value: duty,
      format: function (v) { return v + '%'; }, oninput: function (v) { duty = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الحجز بيضمن تأخير ثابت وبيهدر سعة، والمشاركة بتكسب سعة وبتضيف طابور. الإنترنت كلها مبنية على المشاركة، والتأخير المتغيّر هو التمن.',
      '<b>Takeaway:</b> Reservation buys steady delay and wastes capacity; sharing wins capacity and adds a queue. The Internet is built on sharing, and variable delay is the price.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'store-forward', num: 7, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="6" height="6" rx="1"/><rect x="15" y="9" width="6" height="6" rx="1"/><path d="M9 12h6"/><path d="M12 5v3M12 16v3" opacity=".5"/></svg>',
  title: { ar: 'كل راوتر بياخد الباكيت كله قبل ما يبعته', en: 'Every router swallows the packet before forwarding it' },
  subtitle: { ar: 'تخزين وإعادة إرسال مقابل القطع', en: 'Store-and-forward vs cut-through' },
  card: { ar: 'الراوتر العادي بيستقبل الإطار كامل ويتحقق منه قبل ما يبعت أول بت. التقطيع بيوفّر وقت لكن بيبعت إطارات مكسورة.', en: 'An ordinary router receives the whole frame and checks it before sending a single bit. Cut-through saves time but forwards broken frames.' },
  fact: {
    ar: 'زمن التخزين والإعادة = حجم الباكيت ÷ سرعة الوصلة، ويتكرر عند كل راوتر. باكيت 1500 بايت على خط 1 جيجابت = 12 ميكروثانية لكل قفزة، فـ6 قفزات = 72 ميكروثانية قبل ما يبدأ يطلع من الأخير. التقطيع (cut-through) بيبدأ الإرسال بعد قراءة أول 6 بايتات (عنوان الوجهة) → تأخير القفزة ≈ 48 نانوثانية + تأخير الجهاز، بس بيعدّي الإطارات التالفة والتصادمات. الفرق مهم في التطبيقات الحسّاسة (HPC، تخزين) ومش مهم في الويب.',
    en: 'Store-and-forward delay is packet size divided by link rate, paid at every hop. A 1500-byte packet on a 1 Gbps link costs 12 microseconds per hop, so six hops add 72 microseconds before the last one starts sending. Cut-through starts forwarding after reading the first 6 bytes (the destination MAC), so the per-hop wait is about 48 nanoseconds plus device latency, at the cost of passing along corrupt frames and collisions. The difference matters for HPC and storage traffic, not for web pages.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد القفزات على 100 ميجابت — التأخير بيتضاعف خطيًا، وبعدين بدّل للقطع وشوف الفرق.',
    en: '<b>Try this:</b> add hops at 100 Mbps and watch the delay grow linearly, then switch to cut-through and compare.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3 (frame), Kurose & Ross §1.4 (per-hop delay)', url: 'https://en.wikipedia.org/wiki/Store_and_forward' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var hops = 4, size = 1500, mbps = 1000, mode = 'store';
    var OVERHEAD = 38; // 14 إيثرنت + 20 IP + 4 FCS (بدون هيدر TCP للتبسيط)

    var mHop = api.metric({ label: { ar: 'لكل قفزة', en: 'Per hop' }, unit: 'µs' });
    var mTotal = api.metric({ label: { ar: 'الإجمالي', en: 'Total' }, unit: 'µs' });
    var mGain = api.metric({ label: { ar: 'المكسب بالقطع', en: 'Cut-through gain' }, unit: '×' });
    var mBits = api.metric({ label: { ar: 'زمن البتة', en: 'Bit time' }, unit: 'ns' });
    var fld = api.fields();

    function calc() {
      var rate = mbps * 1e6;                 // بت/ث
      var frameBits = (size + OVERHEAD) * 8;
      var sf = frameBits / rate * 1e6;       // ميكروثانية
      var ct = (6 * 8) / rate * 1e6 + 0.2;   // 6 بايتات + تأخير جهاز تقديري
      var per = mode === 'store' ? sf : ct;
      return { per: per, total: per * hops, bitTime: (1 / rate) * 1e9, sf: sf, ct: ct };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var y = h * 0.30;
      var n = hops + 1;
      var x0 = 30, x1 = w - 30;
      var gap = (x1 - x0) / (n - 1);

      for (var i = 0; i < n; i++) {
        var x = x0 + i * gap;
        var kind = (i === 0 || i === n - 1) ? 'host' : 'router';
        NET.dev(ctx, x, y, kind, {
          r: 13, color: i === 0 ? '#37d6c2' : (i === n - 1 ? '#f7b23f' : '#9a8cf8'),
          label: i === 0 ? api.t('مرسل', 'sender') : (i === n - 1 ? api.t('مستقبل', 'receiver') : api.t('قفزة', 'hop') + ' ' + i)
        });
        if (i < n - 1) NET.link(ctx, x + 16, y, x + gap - 16, y, { color: 'rgba(120,160,200,.35)' });
      }

      // شريط الزمن: كل قفزة بتضيف تأخيرها
      var ty = h * 0.62, tw = x1 - x0;
      var total = c.total;
      var acc = 0;
      for (var j = 0; j < hops; j++) {
        var seg = (c.per / total) * tw;
        ctx.fillStyle = mode === 'store' ? 'rgba(154,140,248,.35)' : 'rgba(91,217,122,.35)';
        ctx.strokeStyle = mode === 'store' ? '#9a8cf8' : '#5bd97a';
        ctx.lineWidth = 1;
        NET.rr(ctx, x0 + acc, ty, Math.max(2, seg), 22, 3); ctx.fill(); ctx.stroke();
        acc += seg + 1;
      }
      NET.text(ctx, api.t('زمن الوصول الكلي', 'total latency') + ' ' + c.total.toFixed(1) + ' µs',
        x0, ty + 42, { size: 10.5, color: '#e8f0fa' });
      NET.text(ctx, mode === 'store' ? api.t('الراوتر بيستنى الإطار كامل', 'router waits for the whole frame')
        : api.t('بيبدأ يبعت بعد أول 6 بايتات', 'starts sending after 6 bytes'),
        x1, ty + 42, { size: 10, align: 'right', color: mode === 'store' ? '#9a8cf8' : '#5bd97a' });

      mHop.set(c.per.toFixed(2));
      mTotal.set(c.total.toFixed(1));
      mGain.set((c.sf / c.ct).toFixed(0));
      mBits.set(c.bitTime.toFixed(1));
      fld.set([
        { k: api.t('الحجم', 'frame size'), v: (size + OVERHEAD) + ' B' },
        { k: api.t('السعة', 'rate'), v: mbps + ' Mbps' },
        { k: api.t('القفزات', 'hops'), v: String(hops) },
        { k: api.t('النمط', 'mode'), v: mode === 'store' ? api.t('تخزين وإعادة', 'store-and-forward') : api.t('قطع', 'cut-through') }
      ], api.t('معطيات', 'inputs'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عدد القفزات', en: 'Hops' }, min: 1, max: 8, step: 1, value: hops,
      oninput: function (v) { hops = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم الإطار', en: 'Frame size' }, min: 64, max: 9000, step: 64, value: size,
      format: function (v) { return v + ' B'; }, oninput: function (v) { size = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'سرعة الوصلة', en: 'Link rate' },
      options: [{ value: 100, label: '100 Mbps' }, { value: 1000, label: '1 Gbps' }, { value: 10000, label: '10 Gbps' }],
      value: 1000, onchange: function (v) { mbps = Number(v); draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'أسلوب التمرير', en: 'Forwarding' },
      options: [{ value: 'store', label: { ar: 'تخزين وإعادة', en: 'Store & forward' } }, { value: 'cut', label: { ar: 'قطع', en: 'Cut-through' } }],
      value: 'store', onchange: function (v) { mode = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التأخير عند كل قفزة = حجم الإطار ÷ السرعة، فالخطوط السريعة والإطارات الصغيرة بتقلله. التقطيع بيقلله أكتر بس بيعدّي الأخطاء — عشان كده السويتشات بتتحول لتخزين وإعادة عند أول خطأ.',
      '<b>Takeaway:</b> Per-hop delay is frame size over rate, so fast links and small frames shrink it. Cut-through shrinks it further but forwards errors, which is why switches fall back to store-and-forward after the first bad frame.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'prop-vs-tx', num: 8, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h18"/><path d="M6 8v8M18 8v8" opacity=".5"/><path d="M9 12h6" stroke-width="3"/></svg>',
  title: { ar: 'تأخير السلك مش تأخير الإرسال', en: 'Time on the wire is not time in the transmitter' },
  subtitle: { ar: 'تأخير الانتشار مقابل تأخير الإرسال', en: 'Propagation vs transmission delay' },
  card: { ar: 'البتة بتاخد وقت تتحول من إشارة (حسب السرعة)، ووقت تاني تمشي في السلك (حسب الطول). الاتنين مختلفين تمامًا.', en: 'A bit takes time to be pushed onto the link (rate) and a different time to travel it (distance). They are not the same delay.' },
  fact: {
    ar: 'تأخير الإرسال = عدد البتات ÷ سرعة الوصلة. تأخير الانتشار = المسافة ÷ سرعة الإشارة (في النحاس والألياف حوالي 2×10⁸ م/ث، أي ثلثي سرعة الضوء في الفراغ). مثال: إطار 1500 بايت على 1 جيجابت = 12 ميكروثانية إرسال. نفس الإطار على 2400 متر = 12 ميكروثانية انتشار. أطول من كده، الانتشار هو الغالب — ولهذا خط 10 جيجابت بين القارات تأخيره من المسافة مش من السرعة.',
    en: 'Transmission delay is bits divided by link rate. Propagation delay is distance divided by signal speed, about 2x10^8 m/s in copper and fibre, two-thirds of the speed of light in vacuum. A 1500-byte frame at 1 Gbps takes 12 microseconds to transmit; the same frame needs 12 microseconds to cross 2400 metres. Beyond that distance, propagation dominates, which is why a 10 Gbps intercontinental link is limited by geography, not by rate.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي المسافة 10000 كم — 50 مللي انتشار، مهما زوّدت السرعة مش هتقل.',
    en: '<b>Try this:</b> set the distance to 10,000 km: 50 ms of propagation that no rate increase can touch.'
  },
  schematic: true,
  source: { label: 'Kurose & Ross §1.4; ITU-T G.652 (fibre, n≈1.47)', url: 'https://en.wikipedia.org/wiki/Propagation_delay' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var distKm = 2400, mbps = 1000, size = 1500;
    var V = 2e8; // سرعة الإشارة في النحاس/الألياف (م/ث) — تبسيط مُعلَن

    var mTx = api.metric({ label: { ar: 'تأخير الإرسال', en: 'Transmission' }, unit: 'µs' });
    var mProp = api.metric({ label: { ar: 'تأخير الانتشار', en: 'Propagation' }, unit: 'µs' });
    var mTot = api.metric({ label: { ar: 'الإجمالي', en: 'Total' }, unit: 'µs' });
    var mDom = api.metric({ label: { ar: 'الغالب', en: 'Dominant' }, unit: '' });
    var fld = api.fields();

    function calc() {
      var tx = ((size + 38) * 8) / (mbps * 1e6) * 1e6;  // ميكروثانية
      var prop = (distKm * 1000) / V * 1e6;
      return { tx: tx, prop: prop, total: tx + prop };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 40, x1 = w - 40, y = h * 0.34;

      NET.dev(ctx, x0 - 10, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مرسل', 'sender') });
      NET.dev(ctx, x1 + 10, y, 'host', { r: 13, color: '#f7b23f', label: api.t('مستقبل', 'receiver') });
      NET.link(ctx, x0 + 14, y, x1 - 14, y, { color: 'rgba(120,160,200,.4)', width: 2 });

      // مقارنة الشريطين: الإرسال والانتشار على نفس المقياس
      var maxV = Math.max(c.tx, c.prop, 1e-6);
      var barW = (x1 - x0) * 0.9, bx = x0 + (x1 - x0) * 0.05;
      var rows = [
        { n: api.t('الإرسال', 'transmission'), v: c.tx, col: '#37d6c2' },
        { n: api.t('الانتشار', 'propagation'), v: c.prop, col: '#9a8cf8' }
      ];
      rows.forEach(function (r, i) {
        var yy = h * 0.58 + i * 40;
        ctx.fillStyle = 'rgba(12,22,36,.9)';
        NET.rr(ctx, bx, yy, barW, 22, 4); ctx.fill();
        ctx.fillStyle = r.col + '55'; ctx.strokeStyle = r.col; ctx.lineWidth = 1.2;
        NET.rr(ctx, bx, yy, Math.max(2, barW * (r.v / maxV)), 22, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, r.n, bx + 6, yy + 15, { size: 9.5, color: '#e8f0fa' });
        NET.text(ctx, r.v.toFixed(1) + ' µs', bx + barW - 6, yy + 15, { size: 10, align: 'right', color: r.col, mono: true });
      });

      NET.text(ctx, api.t('المسافة', 'distance') + ': ' + (distKm >= 1000 ? (distKm / 1000).toFixed(0) + ' km' : distKm + ' m'),
        x0, h * 0.22, { size: 10.5, color: 'rgba(147,166,192,.95)' });
      NET.text(ctx, api.t('سرعة الإشارة 2×10⁸ م/ث', 'signal speed 2x10^8 m/s'),
        x1, h * 0.22, { size: 10, align: 'right', color: 'rgba(147,166,192,.8)' });

      mTx.set(c.tx.toFixed(1));
      mProp.set(c.prop.toFixed(1));
      mTot.set(c.total.toFixed(1));
      mDom.set(c.prop > c.tx ? api.t('انتشار', 'propagation') : api.t('إرسال', 'transmission'));
      fld.set([
        { k: api.t('الحجم', 'frame'), v: (size + 38) + ' B' },
        { k: api.t('السعة', 'rate'), v: mbps + ' Mbps' },
        { k: api.t('المسافة', 'distance'), v: distKm + ' km' },
        { k: api.t('الإرسال', 'tx'), v: c.tx.toFixed(1) + ' µs' },
        { k: api.t('الانتشار', 'prop'), v: c.prop.toFixed(1) + ' µs' }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'المسافة', en: 'Distance' }, min: 0.1, max: 12000, step: 0.1, value: distKm,
      format: function (v) { return v >= 1 ? v.toFixed(v >= 100 ? 0 : 1) + ' km' : (v * 1000).toFixed(0) + ' m'; },
      oninput: function (v) { distKm = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'سرعة الوصلة', en: 'Link rate' },
      options: [{ value: 100, label: '100M' }, { value: 1000, label: '1G' }, { value: 10000, label: '10G' }, { value: 100000, label: '100G' }],
      value: 1000, onchange: function (v) { mbps = Number(v); draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم الإطار', en: 'Frame size' }, min: 64, max: 9000, step: 64, value: size,
      format: function (v) { return v + ' B'; }, oninput: function (v) { size = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> زيادة السرعة بتقلل تأخير الإرسال بس، والمسافة هي اللي بتحكم في الانتشار. عشان كده السيرفر القريب أسرع من سيرفر سريع بعيد.',
      '<b>Takeaway:</b> More bandwidth only cuts transmission delay; distance sets propagation. That is why a nearby server beats a fast distant one.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'duplex-collision', num: 9, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h10M4 8l3-3M4 8l3 3"/><path d="M20 16H10M20 16l-3-3M20 16l-3 3"/></svg>',
  title: { ar: 'هَب ولا سويتش؟ نفس الكابل، عالم مختلف', en: 'Hub or switch? Same cable, a different world' },
  subtitle: { ar: 'الاتجاه المزدوج ومجال التصادم', en: 'Duplex and collision domains' },
  card: { ar: 'الهَب بيخلي كل الأجهزة تتكلم على نفس الخط في نفس الوقت، فبيتصادموا. السويتش بيدي كل جهاز خطه الكامل في الاتجاهين.', en: 'A hub makes every device talk on one shared line at once, so they collide. A switch gives each device its own full-duplex line.' },
  fact: {
    ar: 'في نصف الاتجاه (half duplex) الجهاز بيسمع قبل ما يبعت (CSMA/CD)، ولو اتنين بعتوا في نفس الوقت بيحصل تصادم: بيبطلوا، كل واحد بيستنى عدد عشوائي من «الخانات» (slot = 512 زمن بتة = 51.2 ميكروثانية على 10 ميجابت) والعدد بيتضاعف مع كل تصادم (backoff أُسّي، RFC 802.3). السويتش بيفصل مجال التصادم لكل منفذ، والاتجاه المزدوج بيلغي التصادم تمامًا — عشان كده السرعة الفعلية بتتضاعف مرتين: مفيش تصادم، والاتجاهين شغالين مع بعض.',
    en: 'In half duplex a station listens before it sends (CSMA/CD), and two simultaneous sends collide: both stop and wait a random number of slot times (a slot is 512 bit times, or 51.2 microseconds at 10 Mbps), doubling the range after each collision (exponential backoff, IEEE 802.3). A switch gives every port its own collision domain, and full duplex removes collisions entirely, so usable capacity doubles twice: no collisions, and both directions at once.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد عدد الأجهزة على الهَب — التصادمات بتزيد والكفاءة بتنزل. بدّل لسويتش وكل حاجة تتظبط.',
    en: '<b>Try this:</b> add devices on the hub and watch collisions climb while efficiency drops; switch to a switch and it all clears.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3 §4 (MAC, CSMA/CD), §3.2 (full duplex)', url: 'https://en.wikipedia.org/wiki/Carrier-sense_multiple_access_with_collision_detection' },

  init: function (api) {
    var st = api.stage({ ratio: 0.54 });
    var mode = 'hub', nodes = 3;
    var collisions = 0, sent = 0, t = 0;
    var queue = [];      // محاولات إرسال حالية {node, backoff, active}
    var frameTime = 1.0; // زمن إطار على الخط (ثانية محاكاة)

    var mCol = api.metric({ label: { ar: 'تصادمات', en: 'Collisions' } });
    var mEff = api.metric({ label: { ar: 'الكفاءة', en: 'Efficiency' }, unit: '%' });
    var mRate = api.metric({ label: { ar: 'لكل جهاز', en: 'Per device' }, unit: 'Mbps' });
    var mSent = api.metric({ label: { ar: 'إطارات عدّت', en: 'Frames through' } });
    var fld = api.fields();

    // البداية فيها إرسال جاري فعلًا، عشان أول شاشة تبان فيها حركة مش خط ساكت.
    function reset() {
      collisions = 0; sent = 0; t = 0; queue = [];
      for (var i = 0; i < nodes; i++) queue.push({ node: i, busy: i === 1 ? 0.35 : 0.72, wait: i === 2 ? 0.15 : 0 });
    }

    function step(dt) {
      t += dt;
      var active = [];
      queue.forEach(function (q) {
        if (q.wait > 0) { q.wait -= dt; return; }
        if (q.busy > 0) {
          q.busy -= dt;
          if (q.busy <= 0) { sent++; }
          active.push(q);
          return;
        }
        // عايز يبعت: على السويتش بيبعت فورًا، على الهَب لازم الخط يكون فاضي
        q.busy = frameTime;
      });
      if (mode === 'hub') {
        var sending = queue.filter(function (q) { return q.busy > 0; });
        if (sending.length > 1) {
          collisions++;
          sending.forEach(function (q) { q.busy = 0; q.wait = Math.random() * Math.pow(2, Math.min(6, collisions)) * 0.35; });
        }
      }
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var cx = w / 2, cy = h * 0.50;
      var R = Math.min(w * 0.30, h * 0.32);

      // الجهاز المركزي: هَب (خط مشترك) أو سويتش (خطوط منفصلة)
      NET.dev(ctx, cx, cy, 'switch', {
        r: mode === 'hub' ? 20 : 18, color: mode === 'hub' ? '#ef6472' : '#5bd97a',
        label: mode === 'hub' ? api.t('هَب · خط واحد', 'hub · one line') : api.t('سويتش · خطوط منفصلة', 'switch · separate lines')
      });

      for (var i = 0; i < nodes; i++) {
        var a = -Math.PI / 2 + (i - (nodes - 1) / 2) * (Math.PI * 0.85 / Math.max(1, nodes - 1));
        var x = cx + Math.cos(a) * R * 1.35, y = cy + Math.sin(a) * R * 1.25;
        var q = queue[i] || { busy: 0 };
        var busy = q.busy > 0;
        NET.link(ctx, cx, cy, x, y, {
          color: busy ? (mode === 'hub' ? 'rgba(239,100,114,.9)' : 'rgba(91,217,122,.9)') : 'rgba(120,160,200,.3)',
          width: busy ? 2.4 : 1.4
        });
        NET.dev(ctx, x, y, 'host', { r: 12, color: busy ? (mode === 'hub' ? '#ef6472' : '#5bd97a') : '#93a6c0', label: 'PC' + (i + 1) });
        if (busy) {
          // الباكيت ماشي على الخط
          var f = 1 - q.busy / frameTime;
          NET.pkt(ctx, cx + (x - cx) * (0.45 + 0.5 * f), cy + (y - cy) * (0.45 + 0.5 * f), '▪', { color: mode === 'hub' ? '#ef6472' : '#5bd97a', w: 14, h: 12, glow: false });
        }
      }

      if (mode === 'hub') {
        NET.text(ctx, api.t('كل الأجهزة بتسمع نفس الخط', 'every device hears the same line'), w / 2, h * 0.86, { size: 10.5, align: 'center', color: 'rgba(239,100,114,.9)' });
      } else {
        NET.text(ctx, api.t('كل منفذ مجال تصادم لوحده، والاتجاهين شغالين', 'each port is its own collision domain, both directions live'), w / 2, h * 0.86, { size: 10.5, align: 'center', color: 'rgba(91,217,122,.9)' });
      }

      var eff = sent + collisions ? sent / (sent + collisions) * 100 : 100;
      var per = mode === 'hub' ? (eff / 100) * 10 / nodes : 10;
      mCol.set(String(collisions));
      mEff.set(eff.toFixed(0));
      mRate.set(per.toFixed(1));
      mSent.set(String(sent));
      fld.set([
        { k: api.t('النمط', 'topology'), v: mode === 'hub' ? 'hub / half duplex' : 'switch / full duplex' },
        { k: api.t('الأجهزة', 'stations'), v: String(nodes) },
        { k: 'slot', v: '512 bit times = 51.2 µs @10M' },
        { k: api.t('التصادمات', 'collisions'), v: String(collisions) }
      ], api.t('حالة الخط', 'link state'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'التوصيل', en: 'Topology' },
      options: [{ value: 'hub', label: { ar: 'هَب', en: 'Hub' } }, { value: 'switch', label: { ar: 'سويتش', en: 'Switch' } }],
      value: 'hub', onchange: function (v) { mode = v; reset(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد الأجهزة', en: 'Stations' }, min: 2, max: 6, step: 1, value: nodes,
      oninput: function (v) { nodes = v; reset(); }
    });
    api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Restart' }, ghost: true, onclick: function () { reset(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التصادم مش عيب في الكابل، هو نتيجة المشاركة. السويتش بيحوّل خط واحد مشترك لمجموعة خطوط خاصة، فالتصادم بيختفي والكفاءة تطلع لـ100%.',
      '<b>Takeaway:</b> A collision is not a cable fault, it is the cost of sharing. A switch turns one shared line into private ones, so collisions disappear and efficiency goes to 100%.'));

    reset();
    api.anim(function (dt) { step(dt); draw(); });
  }
});
LAB.define({
  id: 'multiplexing', num: 10, category: 'layers',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 6h4M3 10h4M3 14h4M3 18h4"/><path d="M9 12h12" stroke-width="2"/><path d="M9 12l-2-2M9 12l-2 2" opacity=".5"/></svg>',
  title: { ar: 'إزاي كابل واحد بيشيل مية مكالمة؟', en: 'How one cable carries a hundred conversations' },
  subtitle: { ar: 'التقسيم: ترددي، زمني، وطول موجي', en: 'Multiplexing: frequency, time, wavelength' },
  card: { ar: 'التقسيم الترددي بيقطّع النطاق لشرائح، والزمني بيقطّع الوقت لخانات، والموجي بيقطّع الضوء لألوان. النتيجة واحدة: خط واحد، قنوات كثيرة.', en: 'FDM slices the band into strips, TDM slices time into slots, WDM slices light into colours. Same result: one line, many channels.' },
  fact: {
    ar: 'التقسيم الترددي (FDM) بيحجز لكل قناة نطاق ترددي ثابت، وبينهم «نطاق حماية» عشان ما يتداخلوش — عشان كده الكفاءة أقل من 100%. التقسيم الزمني (TDM) بيدي كل قناة خانة زمنية بالتناوب، وبيضيّع سعة لو القناة ساكتة. التقسيم الموجي (WDM) نفس فكرة FDM بس على الضوء: أطوال موجية مختلفة في نفس الليف، وكل قناة بتاخد سرعة كاملة — تقنيًا 80 قناة × 100 جيجابت في ليف واحد.',
    en: 'FDM reserves a fixed band per channel with a guard band between them, which is why efficiency stays below 100%. TDM gives each channel a repeating time slot and wastes capacity when a channel is idle. WDM is FDM applied to light: different wavelengths in one fibre, each carrying full rate — commercially 80 channels of 100 Gbps in a single fibre.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد القنوات على FDM — نطاقات الحماية بتاكل من السعة. جرّب TDM بنفس العدد وقارن.',
    en: '<b>Try this:</b> add channels in FDM and watch guard bands eat capacity; compare the same count in TDM.'
  },
  schematic: true,
  source: { label: 'ITU-T G.694.1 (DWDM grid), ITU-T G.709 (OTN), Kurose & Ross §1.3', url: 'https://en.wikipedia.org/wiki/Multiplexing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var mode = 'fdm', chans = 4, guard = 10;
    var TOTAL = 100; // وحدة سعة إجمالية

    var mEach = api.metric({ label: { ar: 'لكل قناة', en: 'Per channel' }, unit: '%' });
    var mEff = api.metric({ label: { ar: 'كفاءة', en: 'Efficiency' }, unit: '%' });
    var mGuard = api.metric({ label: { ar: 'حماية', en: 'Guard' }, unit: '%' });
    var mSlots = api.metric({ label: { ar: 'خانات/دورة', en: 'Slots per cycle' } });
    var fld = api.fields();

    function calc() {
      var g = (guard / 100) * TOTAL * (mode === 'fdm' ? (chans - 1) : 0);
      var usable = TOTAL - g;
      return { each: usable / chans, guardTotal: g, eff: usable / TOTAL };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 28, x1 = w - 28, y0 = 46, H = h - 110;
      var cols = ['#37d6c2', '#4aa8e0', '#9a8cf8', '#f7b23f', '#5bd97a', '#ef6472', '#e879a6', '#7ed0ff'];

      NET.text(ctx, mode === 'fdm' ? api.t('ترددي: نطاقات متجاورة + حماية', 'FDM: bands side by side, guard between')
        : mode === 'tdm' ? api.t('زمني: خانات بالتناوب', 'TDM: slots in rotation')
          : api.t('موجي: ألوان في نفس الليف', 'WDM: colours in one fibre'),
        x0, 26, { size: 11, color: '#e8f0fa', weight: 800 });

      if (mode === 'fdm') {
        var bw = (x1 - x0) / chans;
        var gw = bw * (guard / 100);
        for (var i = 0; i < chans; i++) {
          var bx = x0 + i * bw;
          ctx.fillStyle = cols[i % cols.length] + '55'; ctx.strokeStyle = cols[i % cols.length];
          ctx.lineWidth = 1.2;
          NET.rr(ctx, bx + 2, y0, bw - gw - 4, H, 4); ctx.fill(); ctx.stroke();
          NET.text(ctx, api.t('قناة', 'ch') + ' ' + (i + 1), bx + bw / 2 - gw / 2, y0 + H / 2, { size: 10, align: 'center', color: cols[i % cols.length] });
          if (i < chans - 1) {
            // نطاق الحماية: مساحة مهدورة بين القنوات
            ctx.save(); ctx.strokeStyle = 'rgba(239,100,114,.5)'; ctx.setLineDash([3, 3]);
            ctx.beginPath(); ctx.moveTo(bx + bw - gw, y0 + 8); ctx.lineTo(bx + bw - gw, y0 + H - 8); ctx.stroke(); ctx.restore();
          }
        }
        NET.text(ctx, api.t('الحماية', 'guard'), x0 + bw - gw / 2, y0 + H + 16, { size: 9, align: 'center', color: 'rgba(239,100,114,.85)' });
      } else if (mode === 'tdm') {
        // دورة زمنية: خانات لكل قناة، والخانة الساكتة بتضيع
        var cycles = 6, slotW = (x1 - x0) / (chans * cycles);
        for (var cy = 0; cy < cycles; cy++) {
          for (var k = 0; k < chans; k++) {
            var sx = x0 + (cy * chans + k) * slotW;
            ctx.fillStyle = cols[k % cols.length] + '55'; ctx.strokeStyle = cols[k % cols.length];
            ctx.lineWidth = 1;
            NET.rr(ctx, sx + 1, y0 + 10, slotW - 2, H - 20, 3); ctx.fill(); ctx.stroke();
            if (slotW > 24 && cy === 0) NET.text(ctx, String(k + 1), sx + slotW / 2, y0 + 26, { size: 9, align: 'center', color: cols[k % cols.length] });
          }
        }
        NET.text(ctx, api.t('كل دورة = خانة لكل قناة', 'each cycle = one slot per channel'), x0, y0 + H + 16, { size: 9.5, color: 'rgba(147,166,192,.9)' });
      } else {
        // موجي: قنوات بأطوال موجية مختلفة على نفس الليف
        var yStep = H / chans;
        for (var m = 0; m < chans; m++) {
          var yy = y0 + m * yStep;
          var col = ['#e879a6', '#ef6472', '#f7b23f', '#5bd97a', '#37d6c2', '#4aa8e0', '#9a8cf8', '#7ed0ff'][m % 8];
          ctx.strokeStyle = col; ctx.lineWidth = 2.2;
          ctx.beginPath();
          for (var px = x0; px <= x1; px += 3) {
            var amp = Math.min(10, yStep * 0.35);
            ctx.lineTo(px, yy + yStep / 2 + Math.sin((px - x0) / (8 + m * 3)) * amp);
          }
          ctx.stroke();
          NET.text(ctx, 'λ' + (m + 1), x0 - 4, yy + yStep / 2 + 4, { size: 9, align: 'right', color: col, mono: true });
        }
        NET.text(ctx, api.t('ليف واحد، أطوال موجية متعددة', 'one fibre, many wavelengths'), x0, y0 + H + 16, { size: 9.5, color: 'rgba(147,166,192,.9)' });
      }

      mEach.set(c.each.toFixed(1));
      mEff.set((c.eff * 100).toFixed(0));
      mGuard.set((c.guardTotal).toFixed(0));
      mSlots.set(String(chans));
      fld.set([
        { k: api.t('النمط', 'scheme'), v: mode.toUpperCase() },
        { k: api.t('القنوات', 'channels'), v: String(chans) },
        { k: api.t('حماية', 'guard band'), v: guard + '%' },
        { k: api.t('سعة كل قناة', 'per channel'), v: c.each.toFixed(1) + '%' }
      ], api.t('توزيع السعة', 'capacity split'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة التقسيم', en: 'Scheme' },
      options: [{ value: 'fdm', label: { ar: 'ترددي FDM', en: 'FDM' } }, { value: 'tdm', label: { ar: 'زمني TDM', en: 'TDM' } }, { value: 'wdm', label: { ar: 'موجي WDM', en: 'WDM' } }],
      value: 'fdm', onchange: function (v) { mode = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد القنوات', en: 'Channels' }, min: 2, max: 8, step: 1, value: chans,
      oninput: function (v) { chans = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نطاق الحماية', en: 'Guard band' }, min: 0, max: 30, step: 1, value: guard,
      format: function (v) { return v + '%'; }, oninput: function (v) { guard = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التقسيم بيشتري الاستقلال بسعر الحماية والفقد. الحماية بين القنوات والوقت الضايع في الخانات الساكتة هو الثمن الحقيقي لأي مشاركة.',
      '<b>Takeaway:</b> Multiplexing buys independence at the price of guard bands and idle slots. That overhead is the real cost of sharing a link.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ethernet-frame', num: 11, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="2.5" y="7" width="19" height="10" rx="2"/><path d="M7 7v10M12 7v10M17 7v10" opacity=".5"/></svg>',
  title: { ar: 'الإطار اللي كل حاجة بتمشي جوّاه', en: 'The frame everything rides in' },
  subtitle: { ar: 'حقول إطار إيثرنت II', en: 'Ethernet II frame fields' },
  card: { ar: 'إيثرنت مش باكيت ولا مقطع — ده «إطار»: ديباجة، عنوانين MAC، نوع، حمولة، وفحص FCS في الآخر.', en: 'Ethernet carries neither packets nor segments — it carries frames: a preamble, two MAC addresses, a type, the payload, and a trailing FCS.' },
  fact: {
    ar: 'إطار إيثرنت II بيبدأ بديباجة 7 بايت (10101010…) و1 بايت SFD (10101011) للتوافق على السرعة، بعدها 6 بايت عنوان وجهة و6 مصدر و2 نوع (0x0800 = IPv4، 0x86DD = IPv6، 0x8100 = وسم VLAN)، وبعدين الحمولة (46 لـ1500 بايت) و4 بايت FCS (CRC-32). الحجم على السلك من 72 لـ1526 بايت مع الديباجة. الفحص بيغطي من عنوان الوجهة لآخر الحمولة — الديباجة مش داخلة.',
    en: 'An Ethernet II frame starts with a 7-byte preamble of alternating bits and a 1-byte SFD for receiver synchronisation, then a 6-byte destination MAC, 6-byte source, and a 2-byte type (0x0800 IPv4, 0x86DD IPv6, 0x8100 a VLAN tag), followed by the payload (46 to 1500 bytes) and a 4-byte FCS computed with CRC-32. On the wire that is 72 to 1526 bytes including the preamble. The FCS covers the destination address through the payload; the preamble is not included.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل الحمولة لـ46 بايت — أصغر إطار مسموح، وافتح وسم VLAN وشوف 4 بايت بتتدسّ في النص.',
    en: '<b>Try this:</b> shrink the payload to 46 bytes for the smallest legal frame, then switch on the VLAN tag and watch 4 bytes squeeze into the middle.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3-2018 §3.2 (frame format), §3.2.9 (FCS)', url: 'https://en.wikipedia.org/wiki/Ethernet_frame' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var payload = 200, vlan = false, sel = 3;

    var mSize = api.metric({ label: { ar: 'الإطار', en: 'Frame' }, unit: 'B' });
    var mWire = api.metric({ label: { ar: 'على السلك', en: 'On the wire' }, unit: 'B' });
    var mEff = api.metric({ label: { ar: 'الحمولة', en: 'Payload' }, unit: '%' });
    var mFcs = api.metric({ label: { ar: 'مدى الفحص', en: 'FCS covers' }, unit: 'B' });
    var fld = api.fields();

    function segs() {
      var out = [
        { n: api.t('ديباجة', 'pre'), b: 8, c: '#6b809b' },
        { n: 'Dst', b: 6, c: '#37d6c2' },
        { n: 'Src', b: 6, c: '#4aa8e0' }
      ];
      if (vlan) out.push({ n: 'VLAN', b: 4, c: '#7ed0ff' });
      out.push({ n: api.t('نوع', 'type'), b: 2, c: '#f7b23f' });
      out.push({ n: api.t('حمولة', 'payload'), b: Math.max(46, payload), c: '#5bd97a' });
      out.push({ n: 'FCS', b: 4, c: '#ef6472' });
      return out;
    }

    var DETAIL = [
      { k: api.t('الديباجة', 'preamble'), v: '7 × 10101010 + SFD 10101011', note: api.t('تزامن', 'sync') },
      { k: 'Dst MAC', v: 'aa:00:5e:00:53:01', note: api.t('مين هيستقبل', 'who receives') },
      { k: 'Src MAC', v: '3c:22:fb:11:0a:7d', note: api.t('مين بعت', 'who sent') },
      { k: 'Type', v: vlan ? '0x8100 → 0x0800' : '0x0800', note: api.t('IPv4', 'IPv4') },
      { k: api.t('الحمولة', 'payload'), v: Math.max(46, payload) + ' B', note: api.t('أقل من 46 بتتحشى', 'padded below 46') },
      { k: 'FCS', v: 'CRC-32', note: api.t('فحص التلف', 'error check') }
    ];

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var S = segs();
      var r = NET.strip(ctx, 24, h * 0.30, w - 48, 46, S, { span: 1560, min: 10 });

      // مؤشر الحقل المختار
      if (r.segs[sel]) {
        var g = r.segs[sel];
        ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 2;
        NET.rr(ctx, g.x - 1, h * 0.30 - 3, g.w + 2, 52, 4); ctx.stroke();
        NET.text(ctx, api.pick({ ar: 'الحقل المختار', en: 'selected field' }), g.x + g.w / 2, h * 0.30 - 12,
          { size: 9, align: 'center', color: '#f7b23f' });
      }

      NET.text(ctx, api.t('أقصى إطار 1518 بايت · على السلك +8 ديباجة', 'max frame 1518 B · on the wire +8 preamble'),
        24, h - 18, { size: 9.5, color: 'rgba(147,166,192,.85)' });
      NET.text(ctx, (S.reduce(function (a, s) { return a + s.b; }, 0) - 8) + ' B', w - 24, h - 18,
        { size: 11, align: 'right', color: '#e8f0fa', mono: true });

      var frame = S.reduce(function (a, s) { return a + s.b; }, 0) - 8;
      mSize.set(String(frame));
      mWire.set(String(frame + 8));
      mEff.set((payload / frame * 100).toFixed(0));
      mFcs.set(String(frame - 8));
      fld.set(DETAIL, api.t('حقول الإطار', 'frame fields'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'حجم الحمولة', en: 'Payload' }, min: 46, max: 1500, step: 2, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'وسم VLAN 802.1Q', en: '802.1Q VLAN tag' }, value: false,
      onLabel: { ar: '+4 بايت', en: '+4 bytes' }, offLabel: { ar: 'بدون', en: 'none' },
      onchange: function (v) { vlan = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'اقرأ حقل', en: 'Inspect field' },
      options: [{ value: 1, label: 'Dst' }, { value: 2, label: 'Src' }, { value: 3, label: 'Type' }, { value: 4, label: 'FCS' }],
      value: 3, onchange: function (v) { sel = Number(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الإطار هو الوحدة اللي بتتحرك على الكابل، وحجمه الأدنى والأقصى محددين بالمعيار. عناوين MAC هي اللي بتحدد مين يسمع، والنوع بيقول للجهاز إيه اللي جوّه.',
      '<b>Takeaway:</b> The frame is what actually moves on the cable, with a legal minimum and maximum set by the standard. MAC addresses decide who listens, and the type says what is inside.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'mac-anatomy', num: 12, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h7v8H3zM14 8h7v8h-7z" opacity=".45"/><path d="M10 12h4"/></svg>',
  title: { ar: 'عنوان MAC مش رقم عشوائي', en: 'A MAC address is not a random number' },
  subtitle: { ar: 'تشريح عنوان 48 بت', en: 'Anatomy of a 48-bit address' },
  card: { ar: 'أول 24 بت بتبان الشركة المصنّعة (OUI)، وآخر 24 بت رقم الجهاز. وأول بتين في البايت الأول بيقولوا: بث جماعي ولا فردي، ومحلي ولا عالمي.', en: 'The first 24 bits are the vendor (OUI) and the last 24 are the device. The first two bits of octet one say multicast and locally administered.' },
  fact: {
    ar: 'عنوان MAC 48 بت مكتوب 6 بايتات بالهيكس. أول 3 بايتات هي OUI المسجّلة للشركة المصنّعة (مثلًا 3C:22:FB لـ Apple). البت الأقل أهمية في أول بايت (I/G): 0 فردي و1 بث جماعي (multicast). البت اللي بعده (U/L): 0 عالمي من المصنع و1 محلي (بتتغيّر بالبرمجيات — منها MAC randomization في الموبايلات وVMware). عنوان ff:ff:ff:ff:ff:ff بث للكل، و01:00:5e:xx:xx:xx لبث IPv4 الجماعي.',
    en: 'A MAC address is 48 bits written as six hex octets. The first three octets are the vendor OUI, such as 3C:22:FB for Apple. The least significant bit of the first octet is the I/G bit: 0 for an individual address, 1 for a group. The next bit is U/L: 0 for a globally assigned address, 1 for a locally administered one, which is how MAC randomisation on phones and virtual machines works. ff:ff:ff:ff:ff:ff is broadcast, and 01:00:5e:xx:xx:xx is the IPv4 multicast range.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب 01:00:5e:00:00:fb — البت الجماعي متظبّط، والعنوان ده بث IPv4 مش جهاز.',
    en: '<b>Try this:</b> type 01:00:5e:00:00:fb: the group bit is set, so that is IPv4 multicast, not a device.'
  },
  schematic: true,
  source: { label: 'IEEE 802-2014 §4 (address format), IEEE OUI registry, RFC 1112 (multicast MAC)', url: 'https://en.wikipedia.org/wiki/MAC_address' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var mac = '3c:22:fb:11:0a:7d';

    var mOui = api.metric({ label: { ar: 'المصنّع', en: 'OUI' }, unit: '' });
    var mNic = api.metric({ label: { ar: 'رقم الجهاز', en: 'Device part' }, unit: '' });
    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' }, unit: '' });
    var mScope = api.metric({ label: { ar: 'النطاق', en: 'Scope' }, unit: '' });
    var fld = api.fields();

    function octets() {
      var p = mac.split(':').map(function (x) { return x.toUpperCase(); });
      while (p.length < 6) p.push('00');
      return p.slice(0, 6);
    }

    function bits(b) {
      var v = parseInt(b, 16) || 0;
      return ('0000000' + v.toString(2)).slice(-8);
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var o = octets();
      var y = h * 0.26, bw = (w - 60) / 6, bh = 40;

      o.forEach(function (b, i) {
        var x = 30 + i * bw;
        var col = i < 3 ? '#37d6c2' : '#f7b23f';
        ctx.fillStyle = col + '22'; ctx.strokeStyle = col; ctx.lineWidth = 1.3;
        NET.rr(ctx, x + 2, y, bw - 6, bh, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, b, x + bw / 2, y + bh / 2 + 6, { size: 16, align: 'center', color: col, mono: true });
        // البتات تحت كل بايت
        NET.text(ctx, bits(b), x + bw / 2, y + bh + 18, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      });
      // أقواس فوق: OUI ورقم الجهاز
      ctx.strokeStyle = 'rgba(55,214,194,.7)'; ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.moveTo(30, y - 12); ctx.lineTo(30 + 3 * bw - 4, y - 12); ctx.stroke();
      NET.text(ctx, 'OUI · ' + api.t('المصنّع', 'vendor'), 30 + 1.5 * bw, y - 18, { size: 10, align: 'center', color: '#37d6c2' });
      ctx.strokeStyle = 'rgba(247,178,63,.7)';
      ctx.beginPath(); ctx.moveTo(30 + 3 * bw, y - 12); ctx.lineTo(w - 30, y - 12); ctx.stroke();
      NET.text(ctx, api.t('رقم الجهاز', 'device id'), 30 + 4.5 * bw, y - 18, { size: 10, align: 'center', color: '#f7b23f' });

      // تفصيل أول بايت: البتات I/G و U/L
      var b0 = bits(o[0]);
      var bx = 30, by = h * 0.72;
      NET.text(ctx, api.t('أول بايت بالتفصيل', 'first octet, bit by bit'), bx, by - 12, { size: 10, color: 'rgba(147,166,192,.95)' });
      for (var i = 0; i < 8; i++) {
        var bit = b0[i];
        var isIG = i === 7, isUL = i === 6;
        var cw = Math.min(30, (w - 80) / 8);
        var cx = bx + i * (cw + 3);
        ctx.fillStyle = (isIG || isUL) ? 'rgba(247,178,63,.22)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = (isIG || isUL) ? '#f7b23f' : 'rgba(120,160,200,.35)';
        ctx.lineWidth = 1;
        NET.rr(ctx, cx, by, cw, 24, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, bit, cx + cw / 2, by + 16, { size: 11, align: 'center', color: bit === '1' ? '#f7b23f' : 'rgba(200,215,235,.9)', mono: true });
      }
      NET.text(ctx, 'I/G=' + b0[7] + '  U/L=' + b0[6], bx + 8 * (Math.min(30, (w - 80) / 8) + 3) + 8, by + 16,
        { size: 10, color: '#f7b23f', mono: true });

      var isMulti = (parseInt(o[0], 16) & 1) === 1;
      var isLocal = (parseInt(o[0], 16) & 2) === 2;
      mOui.set(o.slice(0, 3).join(':'));
      mNic.set(o.slice(3).join(':'));
      mType.set(isMulti ? api.t('بث جماعي', 'multicast') : api.t('فردي', 'unicast'));
      mScope.set(isLocal ? api.t('محلي', 'local') : api.t('عالمي', 'global'));
      fld.set([
        { k: 'OUI', v: o.slice(0, 3).join(':') },
        { k: api.t('رقم الجهاز', 'device'), v: o.slice(3).join(':') },
        { k: 'I/G', v: b0[7] + (isMulti ? ' (group)' : ' (individual)') },
        { k: 'U/L', v: b0[6] + (isLocal ? ' (local)' : ' (global)') },
        { k: api.t('النوع', 'kind'), v: isMulti ? 'multicast / broadcast' : 'unicast' }
      ], api.t('تفكيك العنوان', 'address breakdown'));
    }

    var inp = api.ui.text(api.panel, {
      label: { ar: 'عنوان MAC', en: 'MAC address' }, value: mac, maxLength: 17,
      oninput: function (v) {
        var clean = v.toLowerCase().replace(/[^0-9a-f:]/g, '');
        if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(clean)) { mac = clean; draw(); }
      }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'أمثلة', en: 'Examples' },
      options: [
        { value: '3c:22:fb:11:0a:7d', label: 'Apple' },
        { value: '01:00:5e:00:00:fb', label: 'Multicast' },
        { value: 'ff:ff:ff:ff:ff:ff', label: 'Broadcast' },
        { value: '02:42:ac:11:00:02', label: 'Docker' }
      ],
      value: '3c:22:fb:11:0a:7d',
      onchange: function (v) { mac = v; inp.set(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> MAC عنوان محلي للشبكة المحلية مش عنوان عالمي — بيتغيّر مع كل قفزة (كل راوتر بيعمل إطار جديد)، وبيتغيّر بالبرمجيات على الموبايل. اللي بيفضل ثابت هو IP.',
      '<b>Takeaway:</b> A MAC is a local address, not a global one: it changes at every hop because each router builds a new frame, and phones rotate it in software. The address that stays put is the IP.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'csmacd-backoff', num: 13, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h4l3-6 4 12 3-6h4"/></svg>',
  title: { ar: 'لما اتنين بيتكلموا في نفس اللحظة', en: 'When two stations talk at once' },
  subtitle: { ar: 'CSMA/CD والتراجع الأُسّي', en: 'CSMA/CD and exponential backoff' },
  card: { ar: 'التصادم مش كارثة، هو جزء من التصميم: الاتنين بيقفوا، كل واحد يستنى عدد عشوائي من الخانات، والمدى بيتضاعف مع كل محاولة.', en: 'A collision is not a disaster, it is part of the design: both stop, each waits a random number of slots, and the range doubles with every attempt.' },
  fact: {
    ar: 'في إيثرنت نصف الاتجاه، الجهاز بيسمع الخط قبل ما يبعت (Carrier Sense)، ولو الخط مشغول بيستنى. لو اتنين بعتوا في نفس الوقت، الإشارتين بيتلخبطوا فيتصادموا: الجهاز بيكمّل 32 بت «إشارة تشويش» (jam) عشان الكل يعرف، وبعدين يقف. بعد كل تصادم بيستنى عدد عشوائي من الخانات بين 0 و2^k−1، حيث k = عدد المحاولات (بحد أقصى 10، وبعد 16 محاولة يستسلم). الخانة = 512 زمن بتة = 51.2 ميكروثانية على 10 ميجابت. التراجع الأُسّي بيقلل فرصة التصادم تاني بنفس الاتنين.',
    en: 'On half-duplex Ethernet a station senses the line before sending and waits while it is busy. If two send at once the signals overlap and collide: each station sends a 32-bit jam signal so everyone notices, then stops. After each collision it waits a random number of slot times between 0 and 2^k minus 1, where k is the attempt number, capped at 10, and gives up after 16 attempts. A slot is 512 bit times, or 51.2 microseconds at 10 Mbps. Exponential backoff makes two stations colliding twice in a row unlikely.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «تصادم» خمس مرات ورا بعض — شوف المدى بيكبر ازاي والانتظار بيطول.',
    en: '<b>Try this:</b> press Collide five times in a row and watch the window grow and the wait stretch out.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3-2018 §4.2.3.2.5 (backoff), §4.2.4 (jam)', url: 'https://en.wikipedia.org/wiki/Exponential_backoff' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var attempt = 1, kA = 0, kB = 0, slotUs = 51.2;

    var mK = api.metric({ label: { ar: 'المدى', en: 'Window' }, unit: 'slots' });
    var mWait = api.metric({ label: { ar: 'أطول انتظار', en: 'Longest wait' }, unit: 'µs' });
    var mTry = api.metric({ label: { ar: 'المحاولة', en: 'Attempt' } });
    var mMax = api.metric({ label: { ar: 'سقف المحاولات', en: 'Give-up at' } });
    var fld = api.fields();

    function roll() {
      var k = Math.min(10, attempt);
      var win = Math.pow(2, k) - 1;
      kA = Math.floor(Math.random() * (win + 1));
      kB = Math.floor(Math.random() * (win + 1));
      if (kA === kB) kB = (kB + 1) % (win + 1);
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var win = Math.pow(2, Math.min(10, attempt)) - 1;
      var x0 = 60, x1 = w - 30;
      var rowY = [h * 0.34, h * 0.56];

      ['A', 'B'].forEach(function (name, i) {
        var slots = name === 'A' ? kA : kB;
        var col = i === 0 ? '#37d6c2' : '#f7b23f';
        NET.text(ctx, api.t('محطة', 'station') + ' ' + name, x0 - 12, rowY[i] + 6, { size: 10, align: 'right', color: col });
        // خط الزمن بالخانات
        ctx.strokeStyle = 'rgba(120,160,200,.35)'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(x0, rowY[i]); ctx.lineTo(x1, rowY[i]); ctx.stroke();
        for (var s = 0; s <= Math.min(16, win + 1); s++) {
          var sx = x0 + (s / Math.max(1, Math.min(16, win + 1))) * (x1 - x0);
          ctx.beginPath(); ctx.moveTo(sx, rowY[i] - 5); ctx.lineTo(sx, rowY[i] + 5); ctx.stroke();
        }
        // الخانة اللي وقعت عليها القرعة
        var fx = x0 + (slots / Math.max(1, Math.min(16, win + 1))) * (x1 - x0);
        ctx.fillStyle = col + '44'; ctx.strokeStyle = col; ctx.lineWidth = 1.6;
        NET.rr(ctx, fx - 7, rowY[i] - 12, 14, 24, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, 'k=' + slots, fx, rowY[i] - 18, { size: 10, align: 'center', color: col, mono: true });
        NET.text(ctx, (slots * slotUs).toFixed(1) + ' µs', fx, rowY[i] + 24, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      });

      // التصادم: شرر في النص
      NET.text(ctx, api.t('تصادم', 'collision') + ' × ' + Math.max(0, attempt - 1), w / 2, 26,
        { size: 12, align: 'center', color: '#ef6472', weight: 800 });
      NET.text(ctx, api.t('المدى الحالي', 'current window') + ': 0 … ' + win + ' ' + api.t('خانة', 'slots'),
        w / 2, h - 18, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mK.set(String(win));
      mWait.set((Math.max(kA, kB) * slotUs).toFixed(1));
      mTry.set(String(attempt));
      mMax.set('16');
      fld.set([
        { k: api.t('المحاولة', 'attempt'), v: String(attempt) },
        { k: 'k = min(10, n)', v: String(Math.min(10, attempt)) },
        { k: api.t('المدى', 'range'), v: '0 … ' + win },
        { k: 'A', v: kA + ' → ' + (kA * slotUs).toFixed(1) + ' µs' },
        { k: 'B', v: kB + ' → ' + (kB * slotUs).toFixed(1) + ' µs' }
      ], api.t('حساب التراجع', 'backoff arithmetic'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'تصادم جديد', en: 'Another collision' },
      onclick: function () { attempt = Math.min(16, attempt + 1); roll(); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابدأ من جديد', en: 'Reset' }, ghost: true,
      onclick: function () { attempt = 1; roll(); draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'سرعة إيثرنت', en: 'Ethernet rate' },
      options: [{ value: 51.2, label: '10 Mbps' }, { value: 5.12, label: '100 Mbps' }],
      value: 51.2, onchange: function (v) { slotUs = Number(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التراجع الأُسّي بيحوّل التصادم من فوضى لاحتمالات: كل محاولة بتوسّع المدى، فاحتمال تصادم تاني بيقل بسرعة. والتصميم كله اتلغى مع السويتشات والاتجاه المزدوج.',
      '<b>Takeaway:</b> Exponential backoff turns collisions into arithmetic: each attempt widens the window, so a second collision gets less likely fast. Switches and full duplex retired the whole mechanism.'));
    roll();
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'mac-learning', num: 14, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="8" y="8" width="8" height="8" rx="1.5"/><path d="M3 12h5M16 12h5M12 3v5M12 16v5"/></svg>',
  title: { ar: 'السويتش بيتعلّم لوحده، من غير أي إعداد', en: 'A switch teaches itself, with no configuration' },
  subtitle: { ar: 'جدول تعلم عناوين MAC', en: 'The MAC address table' },
  card: { ar: 'السويتش بيسجّل عنوان المصدر لكل إطار داخل، وبعد كده يبعت للإطار اللي بعده على المنفذ الصح بس. أول مرة بيبعت للكل.', en: 'A switch records the source address of every frame it receives and afterwards sends only out the right port. The first time, it floods.' },
  fact: {
    ar: 'السويتش بيبني «جدول CAM» تلقائيًا: كل إطار داخل بيسجّل منه (عنوان المصدر + المنفذ + عمر). لما إطار يوصل، بيدوّر على عنوان الوجهة: لو موجود بيبعت على منفذ واحد، ولو مش موجود (unknown unicast) بيبعت على كل المنافذ ما عدا اللي جه منه. العمر الافتراضي 300 ثانية في أغلب الأجهزة، وبعدها العنوان بيتشال. الجدول في سويتش 48 منفذ بيتسع لآلاف العناوين، والسويتشات الكبيرة بتتعلم في الهاردوير بسرعة السلك.',
    en: 'A switch builds its forwarding table on its own: every arriving frame records its source address, the ingress port and an age. When a frame arrives, the switch looks up the destination: a hit sends it out one port, a miss (unknown unicast) floods it to every port except the one it came from. Entries age out after about 300 seconds on most gear. A 48-port switch holds thousands of entries and learns them in hardware at line rate.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ابعت من A لـC أول مرة (بث للكل)، وبعدها ابعت تاني — المرة التانية بقت على منفذ واحد بس.',
    en: '<b>Try this:</b> send A to C once and watch it flood, then send again: the second time it leaves on a single port.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1D §7 (MAC bridge learning, ageing)', url: 'https://en.wikipedia.org/wiki/MAC_address#Unicast_vs._multicast' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    // أربع محطات على منافذ 1..4، وعناوين MAC ثابتة
    var HOSTS = [
      { name: 'A', mac: '00:11:22:33:44:0a', port: 1 },
      { name: 'B', mac: '00:11:22:33:44:0b', port: 2 },
      { name: 'C', mac: '00:11:22:33:44:0c', port: 3 },
      { name: 'D', mac: '00:11:22:33:44:0d', port: 4 }
    ];
    var table = {};        // mac → port
    var src = 0, dst = 2, lastFlood = false, learned = 0, floods = 0;

    var mEntries = api.metric({ label: { ar: 'عناوين متعلمة', en: 'Entries' } });
    var mFlood = api.metric({ label: { ar: 'بث للكل', en: 'Floods' } });
    var mOut = api.metric({ label: { ar: 'منافذ الخروج', en: 'Egress ports' } });
    var mHit = api.metric({ label: { ar: 'نتيجة البحث', en: 'Lookup' }, unit: '' });
    var fld = api.fields();

    function send() {
      var s = HOSTS[src], d = HOSTS[dst];
      var isNew = !table[s.mac];
      table[s.mac] = s.port;
      if (isNew) learned++;
      lastFlood = !table[d.mac];
      if (lastFlood) floods++;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var cx = w / 2, cy = h * 0.46, R = Math.min(w * 0.30, h * 0.30);

      NET.dev(ctx, cx, cy, 'switch', { r: 22, color: '#37d6c2', label: api.t('سويتش', 'switch') });

      HOSTS.forEach(function (hh, i) {
        var a = -Math.PI / 2 + (i - 1.5) * (Math.PI * 0.62 / 1.5);
        var x = cx + Math.cos(a) * R * 1.5, y = cy + Math.sin(a) * R * 1.15;
        var isSrc = i === src, isDst = i === dst;
        var out = isDst || (lastFlood && !isSrc);
        NET.link(ctx, cx, cy, x, y, {
          color: out ? 'rgba(91,217,122,.9)' : (isSrc ? 'rgba(55,214,194,.8)' : 'rgba(120,160,200,.3)'),
          width: out || isSrc ? 2.2 : 1.3
        });
        NET.dev(ctx, x, y, 'host', { r: 13, color: isDst ? '#5bd97a' : (isSrc ? '#37d6c2' : '#93a6c0'), label: hh.name });
        NET.text(ctx, 'port ' + hh.port, x, y + 30, { size: 9, align: 'center', color: 'rgba(147,166,192,.85)', mono: true });
        if (isSrc) NET.pkt(ctx, cx + (x - cx) * 0.55, cy + (y - cy) * 0.55, '▪', { color: '#37d6c2', w: 14, h: 12, glow: false });
      });

      NET.text(ctx, lastFlood ? api.t('الوجهة مش في الجدول → بث على كل المنافذ', 'destination unknown → flooded to every port')
        : api.t('الوجهة في الجدول → منفذ واحد بس', 'destination known → one port only'),
        w / 2, h - 16, { size: 10.5, align: 'center', color: lastFlood ? '#f7b23f' : '#5bd97a' });

      var rows = Object.keys(table).map(function (m) {
        return { k: m.toUpperCase(), v: 'port ' + table[m], note: api.t('عمر 300 ث', 'age 300 s') };
      });
      fld.set(rows.length ? rows : [{ k: api.t('الجدول', 'table'), v: api.t('فاضي', 'empty') }], api.t('جدول CAM', 'CAM table'));

      mEntries.set(String(Object.keys(table).length));
      mFlood.set(String(floods));
      mOut.set(lastFlood ? String(HOSTS.length - 1) : '1');
      mHit.set(lastFlood ? api.t('فشل', 'miss') : api.t('إصابة', 'hit'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'المصدر', en: 'From' },
      options: HOSTS.map(function (hh, i) { return { value: i, label: hh.name }; }),
      value: 0, onchange: function (v) { src = Number(v); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'الوجهة', en: 'To' },
      options: HOSTS.map(function (hh, i) { return { value: i, label: hh.name }; }),
      value: 2, onchange: function (v) { dst = Number(v); }
    });
    api.ui.button(api.panel, { label: { ar: 'ابعت إطار', en: 'Send a frame' }, onclick: send });
    api.ui.button(api.panel, {
      label: { ar: 'امسح الجدول', en: 'Clear the table' }, ghost: true,
      onclick: function () { table = {}; floods = 0; learned = 0; lastFlood = false; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السويتش مش محتاج خريطة، هو بيتعلمها من المصادر. البث بيحصل بس أول مرة، وبعدها الشبكة بتبقى هادية — إلا لو الجدول اتمسح أو العنوان اتحرك.',
      '<b>Takeaway:</b> A switch needs no map; it learns one from source addresses. Flooding happens only the first time, and the network settles, until the table ages out or a device moves.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'broadcast-domain', num: 15, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="2.2"/><path d="M12 9.5V4M12 14.5V20M9.5 12H4M14.5 12H20"/></svg>',
  title: { ar: 'باكيت بث واحد، عشرين نسخة', en: 'One broadcast, twenty copies' },
  subtitle: { ar: 'حجم نطاق البث', en: 'Broadcast domain size' },
  card: { ar: 'إطار بث بيطلع من كل منفذ في كل سويتش. عشر سويتشات متوصّلة معناها إن البث بيتكرر ويوصل لكل جهاز — وده اللي بيقتل الشبكات الكبيرة.', en: 'A broadcast frame leaves every port of every switch. Ten switches in a row means the broadcast repeats and reaches every device, which is what kills big flat networks.' },
  fact: {
    ar: 'نطاق البث = كل الأجهزة اللي بتستقبل نفس إطار البث. السويتش بيمرر البث على كل منافذه (ما عدا منفذ الدخول)، فسلسلة من n سويتش كل واحد فيه 4 منافذ بتعمل عدد نسخ كبير جدًا. البث مش نادر: ARP وDHCP وmDNS كلهم بث. الحل VLAN (بتقسّم النطاق منطقيًا) أو راوتر بيفصل النطاقين. في شبكة كبيرة، بث واحد كل ثانية من كل جهاز ممكن يستهلك الخط كله.',
    en: 'A broadcast domain is every device that receives the same broadcast frame. A switch forwards broadcasts out every port except the ingress one, so a chain of n switches with four ports each multiplies copies fast. Broadcasts are not rare: ARP, DHCP and mDNS all use them. The fix is a VLAN, which splits the domain logically, or a router, which separates two domains. On a large flat network, one broadcast per second per device can eat the link.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد السويتشات لـ8 — شوف عدد النسخ والزمن بيتضاعفوا، وبعدين اقفل «بث» وافتح VLAN.',
    en: '<b>Try this:</b> raise the switch count to 8 and watch copies and time explode, then compare with the VLAN split.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1Q (VLAN), RFC 2131 (DHCP broadcast), RFC 826 (ARP)', url: 'https://en.wikipedia.org/wiki/Broadcast_domain' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var switches = 4, hostsPer = 4, vlan = false;

    var mDom = api.metric({ label: { ar: 'أجهزة في النطاق', en: 'Domain size' } });
    var mCopies = api.metric({ label: { ar: 'نسخ البث', en: 'Copies' } });
    var mTraffic = api.metric({ label: { ar: 'حِمل البث', en: 'Broadcast load' }, unit: '%' });
    var mSaved = api.metric({ label: { ar: 'اللي اتوفّر', en: 'Saved' }, unit: '%' });
    var fld = api.fields();

    function calc() {
      var total = switches * hostsPer + switches; // مضيفين + منافذ سويتش
      var copies = switches * (hostsPer + 1) - 1; // كل سويتش يبعت لكل منفذ ما عدا الداخل
      if (vlan) { copies = Math.ceil(copies / 2); total = Math.ceil(total / 2); }
      var load = Math.min(100, copies * 0.9);
      return { total: total, copies: copies, load: load };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var y = h * 0.44, x0 = 34, x1 = w - 34;
      var step = (x1 - x0) / Math.max(1, switches);

      for (var i = 0; i < switches; i++) {
        var x = x0 + i * step + step / 2;
        var col = vlan ? (i < switches / 2 ? '#37d6c2' : '#f7b23f') : '#4aa8e0';
        NET.dev(ctx, x, y, 'switch', { r: 15, color: col, label: 'SW' + (i + 1) });
        if (i < switches - 1) NET.link(ctx, x + 22, y, x + step - 22, y, { color: 'rgba(120,160,200,.4)' });
        // مضيفين تحت كل سويتش
        for (var k = 0; k < hostsPer; k++) {
          var hx = x + (k - (hostsPer - 1) / 2) * 22;
          NET.link(ctx, x, y + 18, hx, y + 52, { color: vlan && ((k + i) % 2) ? 'rgba(247,178,63,.35)' : 'rgba(120,160,200,.25)', width: 1 });
          NET.dev(ctx, hx, y + 62, 'host', { r: 8, color: vlan && ((k + i) % 2) ? '#f7b23f' : '#93a6c0' });
        }
      }

      // موجة البث: دوائر متسعة من أول سويتش
      if (!vlan) {
        for (var r = 1; r <= 3; r++) {
          ctx.beginPath(); ctx.arc(x0 + step / 2, y, r * step * 0.45, 0, Math.PI * 2);
          ctx.strokeStyle = 'rgba(239,100,114,' + (0.30 - r * 0.07) + ')'; ctx.lineWidth = 1.6; ctx.stroke();
        }
      }
      NET.text(ctx, vlan ? api.t('VLAN: نطاقين منفصلين', 'VLAN: two separate domains') : api.t('بث واحد بيمشي على الكل', 'one broadcast reaching everything'),
        w / 2, h - 16, { size: 10.5, align: 'center', color: vlan ? '#37d6c2' : '#ef6472' });

      mDom.set(String(c.total));
      mCopies.set(String(c.copies));
      mTraffic.set(c.load.toFixed(0));
      mSaved.set(vlan ? '50' : '0');
      fld.set([
        { k: api.t('سويتشات', 'switches'), v: String(switches) },
        { k: api.t('مضيفين/سويتش', 'hosts each'), v: String(hostsPer) },
        { k: api.t('نسخ', 'copies'), v: String(c.copies) },
        { k: 'VLAN', v: vlan ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') }
      ], api.t('المعطيات', 'inputs'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عدد السويتشات', en: 'Switches' }, min: 1, max: 8, step: 1, value: switches,
      oninput: function (v) { switches = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'مضيفين لكل سويتش', en: 'Hosts per switch' }, min: 2, max: 6, step: 1, value: hostsPer,
      oninput: function (v) { hostsPer = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'تقسيم VLAN', en: 'VLAN split' }, value: false,
      onLabel: { ar: 'نطاقين', en: 'two domains' }, offLabel: { ar: 'نطاق واحد', en: 'one domain' },
      onchange: function (v) { vlan = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل منفذ سويتش بيضاعف انتشار البث. الـVLAN مش تحسين شكلي، هو اللي بيخلي الشبكة الكبيرة تشتغل — بيقصّر النطاق بدل ما يسيبه يكبر.',
      '<b>Takeaway:</b> Every switch port multiplies a broadcast. A VLAN is not cosmetic: it is what keeps a large network usable, by cutting the domain short instead of letting it grow.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'arp', num: 16, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 16h16"/><path d="M9 8v8M15 16V8" opacity=".6"/></svg>',
  title: { ar: 'مين صاحب العنوان ده؟ ARP', en: 'Who owns this address? ARP' },
  subtitle: { ar: 'ربط IP بـ MAC', en: 'Binding an IP to a MAC' },
  card: { ar: 'قبل ما يبعت أي إطار، الجهاز بيسأل بصوت عالي: مين صاحب 192.168.1.1؟ والرد بييجي من واحد بس — وبعدها العنوان بيتخزّن.', en: 'Before sending a frame a host asks out loud who owns 192.168.1.1, gets exactly one answer, and caches it.' },
  fact: {
    ar: 'ARP (RFC 826) بيشتغل بين الطبقة 3 و2: الطلب بيتبعت كإطار بث (ff:ff:ff:ff:ff:ff) فيه عنوان IP المطلوب، والرد بييجي أحادي (unicast) فيه عنوان MAC. الرد بيتخزّن في جدول ARP على الجهاز (صلاحية 20 دقيقة تقريبًا في لينكس وويندوز). أجهزة كتير بتعمل «gratuitous ARP» عند التشغيل عشان تحدّث جيرانها وتكتشف تعارض العناوين.',
    en: 'ARP (RFC 826) sits between layer 3 and layer 2: the request goes out as a broadcast frame (ff:ff:ff:ff:ff:ff) carrying the IP being resolved, and the answer comes back as a unicast frame with the MAC. The answer is cached in the host ARP table, typically for around 20 minutes. Many hosts also send a gratuitous ARP at boot to refresh their neighbours and detect address conflicts.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «ابعت» وشوف الخطوتين: بث للكل، وبعدها رد من جهاز واحد بس، والجدول بيتعبّى.',
    en: '<b>Try this:</b> press Send and follow the two steps: a broadcast to everyone, then one unicast reply, and the cache fills in.'
  },
  schematic: true,
  source: { label: 'RFC 826 (ARP), RFC 5227 (address conflict detection)', url: 'https://en.wikipedia.org/wiki/Address_Resolution_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var step = 0; // 0 = مفيش، 1 = طلب بث، 2 = رد، 3 = مخزّن
    var cache = false;
    var TARGET = '192.168.1.1', TMAC = 'aa:00:5e:00:53:01';

    var mFrames = api.metric({ label: { ar: 'إطارات', en: 'Frames' } });
    var mWho = api.metric({ label: { ar: 'الردود', en: 'Replies' } });
    var mCache = api.metric({ label: { ar: 'الجدول', en: 'Cache' }, unit: '' });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 'µs' });
    var fld = api.fields();

    var HOSTS = [
      { ip: '192.168.1.10', mac: '3c:22:fb:11:0a:7d', name: 'PC1' },
      { ip: '192.168.1.1', mac: TMAC, name: api.t('بوابة', 'gateway') },
      { ip: '192.168.1.20', mac: 'b8:27:eb:44:11:22', name: 'PC2' },
      { ip: '192.168.1.30', mac: 'f0:18:98:33:44:55', name: 'PC3' }
    ];

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var cx = w / 2, cy = h * 0.44, R = Math.min(w * 0.32, h * 0.32);
      NET.dev(ctx, cx, cy, 'switch', { r: 18, color: '#37d6c2', label: api.t('سويتش', 'switch') });

      HOSTS.forEach(function (hh, i) {
        var a = -Math.PI / 2 + (i - 1.5) * (Math.PI * 0.6 / 1.5);
        var x = cx + Math.cos(a) * R * 1.45, y = cy + Math.sin(a) * R * 1.2;
        var isTarget = hh.ip === TARGET;
        var receiving = (step === 1 && i !== 0) || (step >= 2 && isTarget) || (step === 1 && i === 0);
        NET.link(ctx, cx, cy, x, y, { color: receiving ? 'rgba(55,214,194,.8)' : 'rgba(120,160,200,.3)', width: receiving ? 2 : 1.2 });
        NET.dev(ctx, x, y, i === 1 ? 'router' : 'host', {
          r: 13, color: isTarget ? '#f7b23f' : '#93a6c0',
          label: hh.name, sub: hh.ip
        });
        // الباكيت على الخط
        if (step === 1 && i !== 0) NET.pkt(ctx, cx + (x - cx) * 0.6, cy + (y - cy) * 0.6, 'ARP?', { color: '#f7b23f', w: 34, h: 15 });
        if (step === 2 && isTarget) NET.pkt(ctx, cx + (x - cx) * 0.6, cy + (y - cy) * 0.6, 'ARP!', { color: '#5bd97a', w: 32, h: 15 });
      });

      var note = step === 0 ? api.t('لسه محصلش حاجة', 'nothing yet')
        : step === 1 ? api.t('بث: مين صاحب ' + TARGET + '؟', 'broadcast: who has ' + TARGET + '?')
          : step === 2 ? api.t('رد واحد فقط من ' + TMAC, 'exactly one reply from ' + TMAC)
            : api.t('العنوان اتخزّن — الإطار الجاي بيتبعت على طول', 'cached — the next frame goes straight out');
      NET.text(ctx, note, w / 2, h - 16, { size: 10.5, align: 'center', color: step === 3 ? '#5bd97a' : 'rgba(200,215,235,.9)' });

      mFrames.set(String(step === 0 ? 0 : step === 1 ? 1 : 2));
      mWho.set(step >= 2 ? '1' : '0');
      mCache.set(cache ? api.t('فيه', 'hit') : api.t('فاضي', 'empty'));
      mTime.set(String(step >= 2 ? 220 : step === 1 ? 110 : 0));
      var rows = [
        { k: 'opcode', v: step === 1 ? '1 (request)' : step >= 2 ? '2 (reply)' : '—' },
        { k: 'sender MAC', v: step === 1 ? HOSTS[0].mac : step >= 2 ? TMAC : '—' },
        { k: 'sender IP', v: step === 1 ? HOSTS[0].ip : step >= 2 ? TARGET : '—' },
        { k: 'target MAC', v: step === 2 ? HOSTS[0].mac : '00:00:00:00:00:00' },
        { k: 'target IP', v: TARGET },
        { k: api.t('إطار الوجهة', 'frame dst'), v: step === 1 ? 'ff:ff:ff:ff:ff:ff' : step >= 2 ? HOSTS[0].mac : '—' }
      ];
      fld.set(rows, api.t('حقول رسالة ARP', 'ARP message fields'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'ابعت ARP', en: 'Send the ARP' },
      onclick: function () { step = 1; cache = false; draw(); setTimeout(function () { step = 2; draw(); setTimeout(function () { step = 3; cache = true; draw(); }, 600); }, 600); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'امسح الجدول', en: 'Clear the cache' }, ghost: true,
      onclick: function () { step = 0; cache = false; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ARP هو الجسر بين عالم IP وعالم MAC. الطلب بث، والرد فردي، والنتيجة بتتخزّن — وكل مشاكل ARP (تسميم، تعارض) بتيجي من إن الرد بيتبعت بدون تحقق.',
      '<b>Takeaway:</b> ARP is the bridge between the IP world and the MAC world: a broadcast request, a unicast reply, a cached result. Every ARP problem, poisoning and conflicts alike, comes from the reply being trusted without verification.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'arp-poisoning', num: 17, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3l8 4v6c0 5-4 7-8 8-4-1-8-3-8-8V7z"/><path d="M9 12l2 2 4-4" opacity=".4"/></svg>',
  title: { ar: 'ARP ما بيسألش «مين بعت؟»', en: 'ARP never asks who sent that' },
  subtitle: { ar: 'تسميم جدول ARP', en: 'ARP cache poisoning' },
  card: { ar: 'أي جهاز يقدر يقول «أنا البوابة» ويبعت الرد؛ الضحية بتصدّقه وتبعت كل حاجة عليه. الحل مش في ARP، الحل في طبقة تانية.', en: 'Any device can claim to be the gateway and answer; the victim believes it and sends everything there. The fix is not in ARP.' },
  fact: {
    ar: 'ARP مفيش فيه تحقق من الهوية: أي رسالة ARP — حتى لو محدش طلبها (gratuitous) — بتحدّث الجدول. مهاجم بيبعت ARP يقول فيه «عنوان البوابة عندي أنا»، فالضحية بتبعت كل ترافيك الخروج لعنوان MAC المهاجم (رجل في النص). الأعراض: اتصال بيقطع، بوابة بتتغيّر، وجدول ARP فيه نفس الـMAC لعناوين IP كتير. الحل: Dynamic ARP Inspection على السويتش، أو ARP ثابت للبوابة، أو عزل المنافذ (port isolation)، وHTTPS عشان المحتوى ما يتقراش.',
    en: 'ARP has no identity check: any ARP message, even an unsolicited one, updates the table. An attacker announces that the gateway address lives at their MAC, and the victim sends all off-network traffic to the attacker — a man in the middle. The symptoms are dropped connections, a gateway that keeps changing, and one MAC appearing against several IPs. The fixes are Dynamic ARP Inspection on the switch, a static gateway entry, port isolation, and HTTPS so the content cannot be read.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل التسميم وشوف جدول الضحية والمسار — كل حاجة بقت رايحة للمهاجم.',
    en: '<b>Try this:</b> turn poisoning on and watch the victim table and the path: everything now goes to the attacker.'
  },
  schematic: true,
  source: { label: 'RFC 826, RFC 5227; Cisco DAI (802.1D bridge security)', url: 'https://en.wikipedia.org/wiki/ARP_spoofing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var poisoned = false;
    var GATEWAY = { ip: '192.168.1.1', mac: 'aa:00:5e:00:53:01' };
    var ATTACKER = { ip: '192.168.1.66', mac: 'de:ad:be:ef:00:66' };
    var VICTIM = { ip: '192.168.1.10', mac: '3c:22:fb:11:0a:7d' };

    var mDst = api.metric({ label: { ar: 'البوابة في الجدول', en: 'Gateway MAC' }, unit: '' });
    var mDiverted = api.metric({ label: { ar: 'الترافيك للمهاجم', en: 'Diverted' }, unit: '%' });
    var mPkts = api.metric({ label: { ar: 'حزم للمهاجم', en: 'Packets to attacker' } });
    var mRisk = api.metric({ label: { ar: 'الخطر', en: 'Risk' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.40;
      var xv = 70, xg = w - 70, xa = w * 0.55;

      NET.dev(ctx, xv, y, 'host', { r: 15, color: '#37d6c2', label: api.t('ضحية', 'victim'), sub: VICTIM.ip });
      NET.dev(ctx, xg, y, 'router', { r: 15, color: '#f7b23f', label: api.t('البوابة', 'gateway'), sub: GATEWAY.ip });
      NET.dev(ctx, xa, y + h * 0.30, 'laptop', { r: 13, color: poisoned ? '#ef6472' : '#6b809b', label: api.t('مهاجم', 'attacker'), sub: ATTACKER.ip });

      NET.link(ctx, xv + 18, y, xg - 18, y, { color: 'rgba(120,160,200,.28)', dash: [4, 4] });
      if (poisoned) {
        NET.arrow(ctx, xv + 20, y + 6, xa - 16, y + h * 0.26, { color: '#ef6472', width: 2.2 });
        NET.arrow(ctx, xa + 16, y + h * 0.26, xg - 20, y + 6, { color: 'rgba(239,100,114,.5)', width: 1.4, dash: [3, 3] });
        NET.text(ctx, api.t('كل الترافيك بيعدّي من هنا', 'all traffic passes here'), (xv + xa) / 2, y + h * 0.26, { size: 10, align: 'center', color: '#ef6472' });
      } else {
        NET.arrow(ctx, xv + 20, y, xg - 20, y, { color: 'rgba(55,214,194,.6)' });
      }
      if (poisoned) {
        NET.pkt(ctx, xa, y - 26, 'ARP', { color: '#ef6472', w: 32, h: 15 });
        NET.text(ctx, api.t('«192.168.1.1 عندي أنا»', '"192.168.1.1 is at my MAC"'), xa, y - 44, { size: 9.5, align: 'center', color: 'rgba(239,100,114,.9)' });
      }

      mDst.set(poisoned ? ATTACKER.mac : GATEWAY.mac);
      mDiverted.set(poisoned ? '100' : '0');
      mPkts.set(poisoned ? '—' : '0');
      mRisk.set(poisoned ? api.t('عالٍ', 'high') : api.t('منخفض', 'low'));
      fld.set([
        { k: api.t('جدول الضحية', 'victim cache'), v: poisoned ? GATEWAY.ip + ' → ' + ATTACKER.mac : GATEWAY.ip + ' → ' + GATEWAY.mac },
        { k: api.t('الحالة', 'state'), v: poisoned ? api.t('مسموم', 'poisoned') : api.t('سليم', 'clean') },
        { k: 'gratuitous', v: poisoned ? 'opcode 2, unsolicited' : '—' },
        { k: api.t('الدفاع', 'defence'), v: 'DAI / static ARP' }
      ], api.t('حالة الجدول', 'cache state'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'تسميم ARP', en: 'ARP poisoning' }, value: false,
      onLabel: { ar: 'المهاجم بيكدب', en: 'attacker lies' }, offLabel: { ar: 'وضع سليم', en: 'clean' },
      onchange: function (v) { poisoned = v; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ثبّت عنوان البوابة', en: 'Pin the gateway entry' }, ghost: true,
      onclick: function () { poisoned = false; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ARP بيثق في أي رد، فالتأمين مش ممكن يكون داخل ARP. الحماية بتيجي من السويتش (DAI) أو إدخال ثابت، والتشفير هو اللي بيمنع القراءة حتى لو المسار اتسرق.',
      '<b>Takeaway:</b> ARP trusts any reply, so the defence cannot live inside ARP. It comes from the switch (DAI) or a static entry, and encryption is what stops the content being read even when the path is stolen.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dup-ip', num: 18, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="8" height="5" rx="1"/><rect x="13" y="13" width="8" height="5" rx="1"/><path d="M7 11v6h6" opacity=".6"/></svg>',
  title: { ar: 'عنوانين لنفس الجهاز = شبكة بتتلخبط', en: 'Two devices, one address: a confused network' },
  subtitle: { ar: 'تعارض العناوين', en: 'Duplicate address conflict' },
  card: { ar: 'لو جهازين خدوا نفس IP، كل واحد فيهم بياخد نص الاتصالات، والاتصال بيقطع بشكل عشوائي من غير سبب واضح.', en: 'If two devices take the same IP they split the traffic between them, and connections drop at random with no obvious cause.' },
  fact: {
    ar: 'لما جهازين يبقى عندهم نفس عنوان IP، جدول ARP عند الجيران بيتبدّل بين عنوانين MAC لنفس الـIP، فالحزم بتتبعت لجهاز مرة وللتاني مرة. النتيجة: اتصالات بتفتح وتقفل، ملفات ناقصة، وأخطاء «الجهاز مش موجود» متقطعة. الاكتشاف: ARP مجاني (gratuitous ARP) عند التشغيل — RFC 5227 بيسمح للجهاز يسأل «مين عنده العنوان ده؟» ويستنى رد؛ لو حد رد يبقى فيه تعارض. DHCP server بيعمل نفس الفحص قبل ما يوزّع (ping/ARP probe).',
    en: 'When two devices share an IP, neighbours keep flipping between two MAC addresses for that IP, so packets alternate between the machines. The result is connections that open and close, partial transfers and intermittent host-unreachable errors. Detection works with a gratuitous ARP probe at boot: RFC 5227 lets a host ask whether anyone already owns the address and wait for a reply. A DHCP server runs the same probe before handing an address out.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل التعارض وشوف جدول ARP بيقلب — كل طلب بيروح لجهاز مختلف.',
    en: '<b>Try this:</b> switch the conflict on and watch the ARP entry flip; each request lands on a different machine.'
  },
  schematic: true,
  source: { label: 'RFC 5227 (IPv4 address conflict detection), RFC 2131 (DHCP)', url: 'https://en.wikipedia.org/wiki/IP_address_conflict' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var conflict = false, flip = 0;

    var mOwners = api.metric({ label: { ar: 'أصحاب العنوان', en: 'Owners' } });
    var mFlip = api.metric({ label: { ar: 'تقليب', en: 'Flapping' } });
    var mLoss = api.metric({ label: { ar: 'فقد متوقّع', en: 'Expected loss' }, unit: '%' });
    var mProbe = api.metric({ label: { ar: 'فحص ARP', en: 'ARP probe' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var IP = '192.168.1.50';
      var A = { mac: '3c:22:fb:11:0a:7d', name: 'PC-A' };
      var B = { mac: 'b8:27:eb:44:11:22', name: 'PC-B' };
      var cx = w / 2, cy = h * 0.46;
      NET.dev(ctx, cx, cy - 40, 'switch', { r: 16, color: '#37d6c2', label: api.t('سويتش', 'switch') });
      NET.dev(ctx, 90, cy + 40, 'host', { r: 14, color: '#37d6c2', label: A.name, sub: IP });
      NET.dev(ctx, w - 90, cy + 40, 'host', { r: 14, color: conflict ? '#ef6472' : '#93a6c0', label: B.name, sub: conflict ? IP : '192.168.1.51' });
      NET.link(ctx, cx, cy - 24, 90, cy + 26, { color: 'rgba(120,160,200,.4)' });
      NET.link(ctx, cx, cy - 24, w - 90, cy + 26, { color: conflict ? 'rgba(239,100,114,.8)' : 'rgba(120,160,200,.4)', width: conflict ? 2 : 1.3 });

      if (conflict) {
        var owner = flip % 2 === 0 ? A : B;
        NET.pkt(ctx, owner === A ? 90 : w - 90, cy + 4, 'ARP!', { color: '#ef6472', w: 34, h: 15 });
        NET.text(ctx, api.t('الرد جاي من', 'reply from') + ' ' + owner.mac, w / 2, h - 16, { size: 10.5, align: 'center', color: '#ef6472' });
      } else {
        NET.text(ctx, api.t('عنوان واحد لكل جهاز — كل حاجة مستقرة', 'one address per device, everything steady'), w / 2, h - 16, { size: 10.5, align: 'center', color: '#5bd97a' });
      }

      mOwners.set(conflict ? '2' : '1');
      mFlip.set(String(flip));
      mLoss.set(conflict ? '50' : '0');
      mProbe.set(conflict ? api.t('فشل', 'failed') : api.t('نجح', 'passed'));
      fld.set([
        { k: api.t('العنوان', 'address'), v: IP },
        { k: 'A', v: A.mac },
        { k: 'B', v: conflict ? IP + ' (conflict)' : '192.168.1.51' },
        { k: 'ARP', v: conflict ? IP + ' → ' + (flip % 2 ? B.mac : A.mac) : IP + ' → ' + A.mac }
      ], api.t('جدول الجيران', 'neighbour table'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'تعارض العناوين', en: 'Address conflict' }, value: false,
      onLabel: { ar: 'PC-B خد نفس العنوان', en: 'PC-B took the same IP' }, offLabel: { ar: 'سليم', en: 'clean' },
      onchange: function (v) { conflict = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> عنوان مكرر بيعمل فشل عشوائي مش واضح، ومش بيبان في أي سجل. الفحص عند التشغيل (ARP probe) وDHCP بيمنعوه — والقاعدة: عناوين ثابتة لازم تتسجّل في مكان واحد.',
      '<b>Takeaway:</b> A duplicate address produces random, unexplained failures that show up in no log. An ARP probe at boot and DHCP prevent it, and static addresses must live in one register.'));
    st.setDraw(draw);
    api.anim(function () { if (conflict) { flip++; if (flip % 30 === 0) draw(); } });
  }
});
LAB.define({
  id: 'pmtud', num: 19, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h6v-4h6v4h6"/><path d="M12 8V4" opacity=".5"/></svg>',
  title: { ar: 'الثقب الأسود: باكيت بيختفي بدون خطأ', en: 'The black hole: a packet that vanishes without an error' },
  subtitle: { ar: 'اكتشاف حجم المسار', en: 'Path MTU discovery' },
  card: { ar: 'لو الباكيت كبير وDF متظبّط والراوتر مش قادر يقطّعه، بيرفضه ويبعت ICMP. لو الـICMP متحجب، المُرسل بيفضل يعيد بدون سبب ظاهر.', en: 'If a packet is too big, DF is set, and the router cannot fragment, it drops it and sends ICMP. Block that ICMP and the sender retries forever with no visible reason.' },
  fact: {
    ar: 'PMTUD (RFC 1191) بيشتغل كده: ابعت بحجمك وبـDF، ولو الراوتر مش قادر يمرّر الحجم ده بيرد ICMP «التقطيع مطلوب» (النوع 3 كود 4) وفيه MTU القفزة. المُرسل بيقلّل حجمه ويجرّب تاني. لو جدار ناري حجب ICMP، المُرسل مش هيعرف حاجة — وده «ثقب أسود»: الاتصال بيفتح والبيانات الكبيرة بتختفي، والصغيرة بتعدّي. الحل: MSS clamping على الراوتر، أو IPv6 (اللي بيعتمد على PMTUD من غير تقطيع عند الراوترات).',
    en: 'Path MTU discovery (RFC 1191) works like this: send at your size with DF set, and any router that cannot forward that size returns ICMP Fragmentation Needed (type 3, code 4) carrying the link MTU. The sender lowers its size and retries. If a firewall blocks that ICMP, the sender learns nothing, which is the black hole: the connection opens, small data passes, large transfers vanish. The fixes are MSS clamping on the router, or IPv6, where routers never fragment and discovery is mandatory.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل ICMP وشوف الباكيت بيتكرر بلا نهاية؛ افتحه وشوف الحجم بينزل لـ1400 ويمشي.',
    en: '<b>Try this:</b> block ICMP and watch the retries pile up; allow it and the size drops to 1400 and goes through.'
  },
  schematic: true,
  source: { label: 'RFC 1191 (PMTUD), RFC 8899 (DPLPMTUD), RFC 8200 (IPv6)', url: 'https://en.wikipedia.org/wiki/Path_MTU_Discovery' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var icmpOk = false, mtu = 1500, tries = 0, learnt = 1500;
    var TUNNEL = 1400;

    var mSize = api.metric({ label: { ar: 'حجم الإرسال', en: 'Send size' }, unit: 'B' });
    var mTries = api.metric({ label: { ar: 'محاولات', en: 'Retries' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mPath = api.metric({ label: { ar: 'MTU المسار', en: 'Path MTU' }, unit: 'B' });
    var fld = api.fields();

    function attempt() {
      tries++;
      if (mtu <= TUNNEL) { draw(); return; }
      if (icmpOk) { learnt = TUNNEL; mtu = TUNNEL; }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.40;
      var nodes = [
        { x: 60, kind: 'host', label: api.t('مرسل', 'sender'), color: '#37d6c2' },
        { x: w * 0.38, kind: 'router', label: 'MTU 1500', color: '#f7b23f' },
        { x: w * 0.62, kind: 'router', label: 'tunnel 1400', color: '#ef6472' },
        { x: w - 60, kind: 'server', label: api.t('مستقبل', 'server'), color: '#5bd97a' }
      ];
      nodes.forEach(function (n, i) {
        NET.dev(ctx, n.x, y, n.kind, { r: 14, color: n.color, label: n.label });
        if (i < nodes.length - 1) NET.link(ctx, n.x + 18, y, nodes[i + 1].x - 18, y, { color: 'rgba(120,160,200,.4)' });
      });

      // الباكيت: بيمشي لحد الراوتر اللي مش قادر
      var blocked = mtu > TUNNEL;
      var px = blocked ? nodes[2].x - 40 : (nodes[3].x - 60);
      NET.pkt(ctx, px, y - 24, mtu + ' B' + (blocked ? ' DF' : ''), { color: blocked ? '#ef6472' : '#5bd97a', w: 66, h: 17 });
      if (blocked) {
        ctx.strokeStyle = 'rgba(239,100,114,.9)'; ctx.lineWidth = 2;
        var bx = nodes[2].x;
        ctx.beginPath(); ctx.moveTo(bx - 9, y - 9); ctx.lineTo(bx + 9, y + 9); ctx.moveTo(bx + 9, y - 9); ctx.lineTo(bx - 9, y + 9); ctx.stroke();
        NET.text(ctx, icmpOk ? api.t('ICMP 3/4: خفّض لـ1400', 'ICMP 3/4: drop to 1400') : api.t('مفيش ICMP — الباكيت ضاع', 'no ICMP — the packet is gone'),
          w / 2, h - 16, { size: 10.5, align: 'center', color: icmpOk ? '#f7b23f' : '#ef6472' });
      } else {
        NET.text(ctx, api.t('عدّى — الحجم مناسب للمسار', 'through: the size fits the path'), w / 2, h - 16, { size: 10.5, align: 'center', color: '#5bd97a' });
      }

      mSize.set(String(mtu));
      mTries.set(String(tries));
      mState.set(blocked ? (icmpOk ? api.t('بيتعلم', 'learning') : api.t('ثقب أسود', 'black hole')) : api.t('شغّال', 'working'));
      mPath.set(String(learnt));
      fld.set([
        { k: 'DF', v: '1' },
        { k: api.t('حجم الإرسال', 'send size'), v: mtu + ' B' },
        { k: 'MTU 1', v: '1500 B' },
        { k: 'MTU 2 (tunnel)', v: TUNNEL + ' B' },
        { k: 'ICMP 3/4', v: icmpOk ? api.t('واصل', 'delivered') : api.t('محجوب', 'blocked') }
      ], api.t('معطيات المسار', 'path facts'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'السماح بـICMP', en: 'Allow ICMP' }, value: false,
      onLabel: { ar: 'واصل', en: 'delivered' }, offLabel: { ar: 'محجوب', en: 'blocked' },
      onchange: function (v) { icmpOk = v; if (!v) { mtu = 1500; learnt = 1500; tries = 0; } draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'ابعت باكيت', en: 'Send a packet' }, onclick: attempt });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true,
      onclick: function () { mtu = 1500; learnt = 1500; tries = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> حجب ICMP مش «تأمين»، هو اللي بيعمل الثقب الأسود. البروتوكول محتاج رسائل الخطأ عشان يتصرف — نفس القاعدة في TCP وICMP وDNS.',
      '<b>Takeaway:</b> Blocking ICMP is not hardening, it is how black holes are made. Protocols need their error messages to adapt, and the same is true of TCP and DNS.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'speed-ladder', num: 20, category: 'ethernet',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18h4v-4h4v-4h4V6h4"/><path d="M4 20h16" opacity=".4"/></svg>',
  title: { ar: 'من 10 ميجا لـ400 جيجا: سلّم إيثرنت', en: 'From 10 Mbps to 400 Gbps: the Ethernet ladder' },
  subtitle: { ar: 'السرعات والترميز', en: 'Rates and line coding' },
  card: { ar: 'كل جيل بيضاعف السرعة 10 مرات تقريبًا، وكل جيل بيدفع «ضريبة ترميز» مختلفة — من 25% في 8b/10b لـ3% في 64b/66b.', en: 'Each generation roughly multiplies rate by ten, and each pays a different coding tax: 25% with 8b/10b, about 3% with 64b/66b.' },
  fact: {
    ar: 'إيثرنت بدأ 10 ميجابت (1983) ووصل 400 جيجابت (2017). الترميز هو اللي بيحدد الفرق بين سرعة الخط والسرعة الفعلية: 8b/10b (جيل 1G) بياخد 10 بتات على السلك لكل 8 بتات بيانات = 25% ضريبة، عشان يضمن توازن التيار المستمر وكشف الأخطاء. 64b/66b (من 10G) بياخد 66 بت لكل 64 = 3.1% بس. عشان كده 10 جيجابت محتاجة خط 10.3125 جيجا بود، و1 جيجابت محتاجة 1.25 جيجا بود.',
    en: 'Ethernet started at 10 Mbps in 1983 and reached 400 Gbps in 2017. Line coding explains the gap between the wire rate and the usable rate: 8b/10b on 1GBASE takes 10 bits on the wire for every 8 bits of data, a 25% tax that keeps DC balance and allows error detection, while 64b/66b from 10GBASE on takes 66 bits per 64, only 3.1%. That is why 10 Gigabit Ethernet runs at 10.3125 Gbaud while 1 Gigabit runs at 1.25 Gbaud.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار 1 جيجا وشوف الضريبة 25%، وبعدين 100 جيجا — نفس الحجم بياخد وقت أقل بآلاف المرات.',
    en: '<b>Try this:</b> pick 1 Gigabit and read the 25% tax, then 100 Gigabit: the same file takes thousands of times less.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3-2018 (clauses 3, 36, 49, 80, 91), IEEE 802.3bs (400G)', url: 'https://en.wikipedia.org/wiki/Ethernet_physical_layer' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    // كل جيل: الاسم، السرعة بالميجابت، الترميز، ونسبة الضريبة
    var GEN = [
      { n: '10BASE-T', mbps: 10, code: 'Manchester', tax: 0, year: 1990 },
      { n: '100BASE-TX', mbps: 100, code: '4B/5B + MLT-3', tax: 25, year: 1995 },
      { n: '1000BASE-T', mbps: 1000, code: '8b/10b (PAM-5)', tax: 25, year: 1999 },
      { n: '10GBASE-R', mbps: 10000, code: '64b/66b', tax: 3.1, year: 2002 },
      { n: '40GBASE-R', mbps: 40000, code: '64b/66b ×4', tax: 3.1, year: 2010 },
      { n: '100GBASE-R', mbps: 100000, code: '64b/66b ×20', tax: 3.1, year: 2010 },
      { n: '400GBASE-R', mbps: 400000, code: 'PAM4 + RS-FEC', tax: 6.25, year: 2017 }
    ];
    var idx = 2;

    var mRate = api.metric({ label: { ar: 'السرعة', en: 'Rate' }, unit: 'Gbps' });
    var mTax = api.metric({ label: { ar: 'ضريبة الترميز', en: 'Coding tax' }, unit: '%' });
    var mBaud = api.metric({ label: { ar: 'البود', en: 'Baud' }, unit: 'GBd' });
    var mTime = api.metric({ label: { ar: 'وقت 1 جيجا', en: 'Time for 1 GB' }, unit: 's' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var g = GEN[idx];
      var x0 = 60, x1 = w - 30;
      // محور لوغاريتمي: 10 ميجا → 400 جيجا
      function X(mbps) { return x0 + (Math.log10(mbps) - 1) / (Math.log10(400000) - 1) * (x1 - x0); }
      var y = h * 0.52;
      ctx.strokeStyle = 'rgba(120,160,200,.35)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x0, y); ctx.lineTo(x1, y); ctx.stroke();
      GEN.forEach(function (gg, i) {
        var x = X(gg.mbps);
        var on = i === idx;
        ctx.beginPath(); ctx.arc(x, y, on ? 7 : 3.5, 0, 6.3);
        ctx.fillStyle = on ? '#37d6c2' : 'rgba(147,166,192,.55)'; ctx.fill();
        if (on) { ctx.strokeStyle = 'rgba(55,214,194,.45)'; ctx.lineWidth = 6; ctx.stroke(); }
        NET.text(ctx, gg.n, x, y + (i % 2 ? 30 : 46), { size: 8.5, align: 'center', color: on ? '#37d6c2' : 'rgba(147,166,192,.8)', mono: true });
        NET.text(ctx, String(gg.year), x, y + (i % 2 ? 44 : 60), { size: 8, align: 'center', color: 'rgba(107,128,155,.9)', mono: true });
      });

      // شريط الضريبة: بيانات مقابل ترميز
      var by = h * 0.20, bw = x1 - x0;
      ctx.fillStyle = 'rgba(55,214,194,.30)';
      NET.rr(ctx, x0, by, bw * (1 - g.tax / 100), 18, 3); ctx.fill();
      ctx.fillStyle = 'rgba(239,100,114,.35)';
      NET.rr(ctx, x0 + bw * (1 - g.tax / 100), by, bw * (g.tax / 100), 18, 3); ctx.fill();
      NET.text(ctx, api.t('بيانات', 'data') + ' ' + (100 - g.tax).toFixed(0) + '%', x0 + 4, by - 6, { size: 9, color: '#37d6c2' });
      NET.text(ctx, api.t('ترميز', 'coding') + ' ' + g.tax + '%', x1, by - 6, { size: 9, align: 'right', color: '#ef6472' });

      mRate.set((g.mbps / 1000).toFixed(g.mbps >= 10000 ? 0 : 1));
      mTax.set(String(g.tax));
      mBaud.set((g.mbps * (1 + g.tax / 100) / 1000).toFixed(2));
      mTime.set((8 * 1000 / g.mbps).toFixed(g.mbps >= 1000 ? 3 : 1));
      fld.set([
        { k: api.t('المعيار', 'standard'), v: g.n },
        { k: api.t('السرعة', 'rate'), v: g.mbps >= 1000 ? (g.mbps / 1000) + ' Gbps' : g.mbps + ' Mbps' },
        { k: api.t('الترميز', 'coding'), v: g.code },
        { k: api.t('الضريبة', 'tax'), v: g.tax + '%' },
        { k: api.t('البود', 'baud'), v: (g.mbps * (1 + g.tax / 100) / 1000).toFixed(2) + ' GBd' },
        { k: api.t('سنة', 'year'), v: String(g.year) }
      ], api.t('الجيل المختار', 'selected generation'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'الجيل', en: 'Generation' }, min: 0, max: GEN.length - 1, step: 1, value: idx,
      format: function (v) { return GEN[v].n; }, oninput: function (v) { idx = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الوسيط', en: 'Medium' },
      options: [{ value: 'cu', label: api.t('نحاس', 'copper') }, { value: 'fib', label: api.t('ألياف', 'fibre') }],
      value: 'cu', onchange: function () {}
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرعة المعلنة على الوصلة مش السرعة اللي بياناتك بتاخدها. الترميز بيدفع ضريبة ثابتة، والأجيال الحديثة قلّلتها لـ3% بدل 25%.',
      '<b>Takeaway:</b> The rate printed on a link is not the rate your data gets. Coding takes a fixed tax, and newer generations cut it from 25% to about 3%.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ipv4-header', num: 21, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18M9 10v9M15 10v9" opacity=".5"/></svg>',
  title: { ar: 'عشرين بايت بتحكم في كل رحلة', en: 'Twenty bytes that steer every journey' },
  subtitle: { ar: 'هيدر IPv4 بالحقول', en: 'The IPv4 header, field by field' },
  card: { ar: 'الهيدر 20 بايت: نسخة، طول، TTL، بروتوكول، عنوانين، وفحص. كل حقل فيه بيعمل حاجة محددة على الطريق.', en: 'The header is 20 bytes: version, length, TTL, protocol, two addresses and a checksum. Every field does one specific job along the path.' },
  fact: {
    ar: 'هيدر IPv4 الأدنى 20 بايت (لحد 60 مع الخيارات). الحقول المهمة: IHL (طول الهيدر بوحدات 4 بايت)، Total Length (الهيدر + البيانات، بحد أقصى 65,535)، Identification وFlags وFragment Offset (للتقطيع)، TTL (بيقلّل عند كل راوتر ولو وصل صفر الباكيت بيتمسح ويتبعت ICMP)، Protocol (6 = TCP، 17 = UDP، 1 = ICMP)، وHeader Checksum (بيتحسب على الهيدر بس، وكل راوتر بيعيد حسابه لأن TTL اتغيّر).',
    en: 'The IPv4 header is at least 20 bytes and up to 60 with options. The fields that matter: IHL (header length in 4-byte words), total length (header plus data, up to 65,535), identification, flags and fragment offset for fragmentation, TTL (decremented by every router, and at zero the packet is dropped and an ICMP message returned), protocol (6 TCP, 17 UDP, 1 ICMP), and the header checksum, which covers only the header and is recomputed at every router because the TTL changed.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> نزّل الـTTL لـ1 وشوف الراوتر الأول بيرفض؛ وزوّد الخيارات وشوف الهيدر بيكبر والحمولة بتقل.',
    en: '<b>Try this:</b> drop the TTL to 1 and the first router refuses it; add options and watch the header grow while the payload shrinks.'
  },
  schematic: true,
  source: { label: 'RFC 791 §3.1 (header format), RFC 2474 (DSCP)', url: 'https://en.wikipedia.org/wiki/IPv4_header' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var ttl = 64, options = false, payload = 1200;

    var mLen = api.metric({ label: { ar: 'الطول الكلي', en: 'Total length' }, unit: 'B' });
    var mHdr = api.metric({ label: { ar: 'الهيدر', en: 'Header' }, unit: 'B' });
    var mHops = api.metric({ label: { ar: 'قفزات متبقية', en: 'Hops left' } });
    var mEff = api.metric({ label: { ar: 'الحمولة', en: 'Payload' }, unit: '%' });
    var fld = api.fields();

    // الحقول في صفوف 32 بت، زي ما هي مرسومة في RFC 791
    function rows() {
      var hdr = options ? 40 : 20;
      return [
        [
          { n: 'Ver 4', b: 4, c: '#37d6c2' }, { n: 'IHL ' + (hdr / 4), b: 4, c: '#37d6c2' },
          { n: 'DSCP', b: 6, c: '#4aa8e0' }, { n: 'ECN', b: 2, c: '#4aa8e0' },
          { n: api.t('الطول', 'Total len'), b: 16, c: '#f7b23f' }
        ],
        [
          { n: 'ID', b: 16, c: '#9a8cf8' }, { n: 'Flags', b: 3, c: '#9a8cf8' }, { n: 'Offset', b: 13, c: '#9a8cf8' }
        ],
        [
          { n: 'TTL ' + ttl, b: 8, c: '#ef6472' }, { n: 'Proto 6', b: 8, c: '#5bd97a' }, { n: 'Checksum', b: 16, c: '#e879a6' }
        ],
        [{ n: api.t('عنوان المصدر', 'Source IP'), b: 32, c: '#37d6c2' }],
        [{ n: api.t('عنوان الوجهة', 'Destination IP'), b: 32, c: '#f7b23f' }]
      ];
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var R = rows(), y = 34, rh = 30, x0 = 20, x1 = w - 20;
      R.forEach(function (r, i) {
        NET.strip(ctx, x0, y + i * (rh + 8), x1 - x0, rh, r, { span: 32, bytes: false, size: 9, min: 14, gap: 2 });
      });
      if (options) {
        NET.text(ctx, api.t('خيارات 20 بايت (نادرة الاستخدام)', '20 bytes of options (rarely used)'),
          w / 2, y + 5 * (rh + 8) + 4, { size: 9.5, align: 'center', color: 'rgba(147,166,192,.9)' });
      }
      NET.text(ctx, api.t('٥ صفوف × ٤ بايت = ٢٠ بايت', 'five rows of four bytes = 20 bytes'),
        x0, h - 12, { size: 9.5, color: 'rgba(147,166,192,.8)' });

      var hdr = options ? 40 : 20;
      mLen.set(String(hdr + payload));
      mHdr.set(String(hdr));
      mHops.set(String(ttl));
      mEff.set((payload / (hdr + payload) * 100).toFixed(0));
      fld.set([
        { k: 'version', v: '4' },
        { k: 'IHL', v: String(hdr / 4) + ' (×4 = ' + hdr + ' B)' },
        { k: 'total length', v: String(hdr + payload) },
        { k: 'TTL', v: String(ttl) },
        { k: 'protocol', v: '6 (TCP)' },
        { k: 'checksum', v: api.t('يُحسب لكل قفزة', 'recomputed per hop') }
      ], api.t('قيم الحقول', 'field values'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'TTL', en: 'TTL' }, min: 1, max: 255, step: 1, value: ttl,
      oninput: function (v) { ttl = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Payload' }, min: 0, max: 1480, step: 20, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'خيارات IPv4', en: 'IPv4 options' }, value: false,
      onLabel: { ar: '+20 بايت', en: '+20 bytes' }, offLabel: { ar: 'بدون', en: 'none' },
      onchange: function (v) { options = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الهيدر ثابت الحجم في الغالب (20 بايت)، والـTTL هو اللي بيمنع الباكيت من الدوران للأبد، والـchecksum بيتحسب على الهيدر بس — عشان كده كل قفزة بتعيد حسابه.',
      '<b>Takeaway:</b> The header is almost always 20 bytes, the TTL is what stops a packet circling forever, and the checksum covers only the header, which is why every hop recomputes it.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'classful-cidr', num: 22, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 7h7M3 12h7M3 17h7"/><path d="M14 7h7M14 12h7M14 17h7" opacity=".45"/></svg>',
  title: { ar: 'ليه الأقسام القديمة (Class A/B/C) ماتت', en: 'Why the old address classes died' },
  subtitle: { ar: 'من التقسيم بالقسمة لـCIDR', en: 'From classes to CIDR' },
  card: { ar: 'زمان كان العنوان بيبدأ ببايت بيحدد حجم الشبكة. ده ضيّع ملايين العناوين، فاتغيّرت القاعدة: أي بادئة، والحجم يتحدد بالبادئة مش بأول رقم.', en: 'The first byte used to fix the network size, which wasted millions of addresses. So the rule changed: any prefix, and size comes from the prefix, not the first octet.' },
  fact: {
    ar: 'التقسيم القديم (RFC 791) كان بيحدد الفئة من أول بتات: A (0xxx) شبكة /8 بـ16 مليون عنوان، B (10xx) /16 بـ65,534، C (110x) /24 بـ254. المشكلة إن شبكة محتاجة 300 جهاز كانت بتاخد /16 كامل (65 ألف عنوان) وتضيّع 65 ألف. CIDR (RFC 1519) لغى الفئات: البادئة بتتكتب مع العنوان (192.168.1.0/26) وأي طول من 0 لـ32 مسموح. النتيجة: تجميع المسارات (route summarisation) وتوزيع أدقّ.',
    en: 'Classful addressing (RFC 791) read the class from the leading bits: A (0xxx) a /8 with 16 million addresses, B (10xx) a /16 with 65,534, C (110x) a /24 with 254. A site needing 300 hosts had to take a whole /16 and waste 65,000 addresses. CIDR (RFC 1519) removed the classes: the prefix is written with the address (192.168.1.0/26) and any length from 0 to 32 is legal, which allows route summarisation and much tighter allocation.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب عدد أجهزة وشوف الحجم بالقسمة مقابل CIDR — الفرق هو العناوين الضايعة.',
    en: '<b>Try this:</b> set the host count and compare the classful size with the CIDR size: the gap is the waste.'
  },
  schematic: true,
  source: { label: 'RFC 791 (classful), RFC 1519 / RFC 4632 (CIDR)', url: 'https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var need = 300;

    var mClass = api.metric({ label: { ar: 'الفئة القديمة', en: 'Class' }, unit: '' });
    var mCidr = api.metric({ label: { ar: 'بادئة CIDR', en: 'CIDR prefix' }, unit: '' });
    var mWaste = api.metric({ label: { ar: 'عناوين ضايعة', en: 'Wasted' } });
    var mSave = api.metric({ label: { ar: 'توفير', en: 'Saved' }, unit: '%' });
    var fld = api.fields();

    function fit() {
      // أصغر بادئة تكفي: 2^h − 2 ≥ need
      var h = 2;
      while (Math.pow(2, h) - 2 < need) h++;
      var cidr = 32 - h;
      // الفئة القديمة: أول بادئة أكبر من أو تساوي الاحتياج
      var cls = need <= 254 ? { n: 'C', p: 24, hosts: 254 } : need <= 65534 ? { n: 'B', p: 16, hosts: 65534 } : { n: 'A', p: 8, hosts: 16777214 };
      var waste = cls.hosts - need;
      return { cidr: cidr, cls: cls, waste: waste, size: Math.pow(2, 32 - cidr) };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = fit();
      var y = h * 0.34, x0 = 40, x1 = w - 40;
      var maxHosts = Math.max(c.cls.hosts, c.size);

      function bar(yy, label, hosts, col, note) {
        ctx.fillStyle = 'rgba(12,22,36,.95)';
        NET.rr(ctx, x0, yy, x1 - x0, 26, 4); ctx.fill();
        var f = Math.max(0.01, hosts / maxHosts);
        ctx.fillStyle = col + '55'; ctx.strokeStyle = col; ctx.lineWidth = 1.2;
        NET.rr(ctx, x0, yy, (x1 - x0) * f, 26, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, label, x0 + 8, yy + 17, { size: 10, color: '#e8f0fa' });
        NET.text(ctx, hosts.toLocaleString('en-US') + ' ' + api.t('عنوان', 'addresses'), x1 - 8, yy + 17,
          { size: 10, align: 'right', color: col, mono: true });
        if (note) NET.text(ctx, note, x1 - 8, yy + 40, { size: 9, align: 'right', color: 'rgba(147,166,192,.85)' });
      }
      bar(y, api.t('بالقسمة القديمة', 'classful') + ' /' + c.cls.p + ' (Class ' + c.cls.n + ')', c.cls.hosts, '#ef6472', api.t('ضياع', 'waste') + ' ' + c.waste.toLocaleString('en-US'));
      bar(y + 62, 'CIDR /' + c.cidr, c.size, '#37d6c2', api.t('يكفي بالظبط', 'just enough'));

      NET.text(ctx, api.t('محتاج', 'needs') + ' ' + need + ' ' + api.t('جهاز', 'hosts'), w / 2, 26,
        { size: 11, align: 'center', color: '#e8f0fa' });

      mClass.set('Class ' + c.cls.n + ' /' + c.cls.p);
      mCidr.set('/' + c.cidr);
      mWaste.set(c.waste.toLocaleString('en-US'));
      mSave.set((c.waste / c.cls.hosts * 100).toFixed(1));
      fld.set([
        { k: api.t('المطلوب', 'needed'), v: String(need) },
        { k: api.t('حجم CIDR', 'CIDR size'), v: String(c.size) },
        { k: api.t('الفئة', 'class'), v: 'Class ' + c.cls.n + ' = /' + c.cls.p },
        { k: api.t('الضياع', 'waste'), v: String(c.waste) }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عدد الأجهزة المطلوب', en: 'Hosts needed' }, min: 10, max: 20000, step: 10, value: need,
      format: function (v) { return v.toLocaleString('en-US'); }, oninput: function (v) { need = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الفئات كانت بتقرّب لفوق بقسوة. CIDR خلّى الحجم يتبع الاحتياج، وفتح باب تجميع المسارات — وده اللي خلّى جدول توجيه الإنترنت يفضل صغير.',
      '<b>Takeaway:</b> Classes rounded up brutally; CIDR makes size follow need and opened the door to route summarisation, which is what keeps the Internet routing table small.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'mask-arithmetic', num: 23, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h16"/><path d="M4 6h16M4 18h16" opacity=".4"/><path d="M8 8v8M16 8v8"/></svg>',
  title: { ar: 'القناع هو اللي بيرسم حدود الشبكة', en: 'The mask draws the boundary of the network' },
  subtitle: { ar: 'حساب الشبكة والبث والمدى', en: 'Network, broadcast and range arithmetic' },
  card: { ar: 'القناع بيقول: أول كام بت عنوان شبكة، والباقي عنوان جهاز. منه بتطلع الشبكة والبث وأول وآخر عنوان صالح.', en: 'The mask says how many leading bits are network and the rest are host. From it come the network address, the broadcast and the usable range.' },
  fact: {
    ar: 'القناع /p معناه أول p بت في العنوان هي الشبكة. مثلًا 192.168.1.130/26: القناع 255.255.255.192، فالحجم 64 عنوان، والشبكة 192.168.1.128، والبث 192.168.1.191، والمدى الصالح 129 إلى 190 (62 عنوان، لأن أول عنوان للشبكة وآخر عنوان للبث). القاعدة: الشبكة = العنوان AND القناع، والبث = الشبكة OR (NOT القناع). الحساب في المحاكاة بأعداد 32-بت صحيحة عشان مفيش أخطاء تقريب.',
    en: 'A /p mask means the first p bits are the network. Take 192.168.1.130/26: the mask is 255.255.255.192, so the block is 64 addresses, the network is 192.168.1.128, the broadcast is 192.168.1.191, and the usable range is 129 to 190, which is 62 addresses because the first is the network and the last is broadcast. The rules: network equals address AND mask, broadcast equals network OR NOT mask. The arithmetic here uses 32-bit integers, so nothing is rounded.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك البادئة من /24 لـ/26 وشوف العنوان بيتنقل لشبكة تانية — نفس الـIP، شبكة مختلفة.',
    en: '<b>Try this:</b> move the prefix from /24 to /26 and the same IP lands in a different network.'
  },
  schematic: true,
  source: { label: 'RFC 950 (subnetting), RFC 4632 (CIDR)', url: 'https://en.wikipedia.org/wiki/Subnetwork' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var ip = '192.168.1.130', prefix = 26;

    var mNet = api.metric({ label: { ar: 'الشبكة', en: 'Network' }, unit: '' });
    var mBcast = api.metric({ label: { ar: 'البث', en: 'Broadcast' }, unit: '' });
    var mHosts = api.metric({ label: { ar: 'عناوين صالحة', en: 'Usable' } });
    var mMask = api.metric({ label: { ar: 'القناع', en: 'Mask' }, unit: '' });
    var fld = api.fields();

    function calc() {
      var i = NET.ip.toInt(ip);
      if (i === null) return null;
      var n = NET.ip.net(i, prefix), b = NET.ip.bcast(i, prefix);
      return { i: i, n: n, b: b, mask: NET.ip.maskInt(prefix), hosts: NET.ip.hosts(prefix) };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      if (!c) {
        NET.text(ctx, api.t('عنوان غير صالح', 'invalid address'), w / 2, h / 2, { size: 14, align: 'center', color: '#ef6472' });
        return;
      }
      // رسم 32 بت: أول p بت شبكة، والباقي جهاز
      var y = 40, bw = (w - 60) / 32, bh = 26;
      var bits = ('00000000000000000000000000000000' + (c.i >>> 0).toString(2)).slice(-32);
      for (var k = 0; k < 32; k++) {
        var x = 30 + k * bw;
        var isNet = k < prefix;
        ctx.fillStyle = isNet ? 'rgba(55,214,194,.25)' : 'rgba(247,178,63,.22)';
        ctx.strokeStyle = isNet ? '#37d6c2' : '#f7b23f'; ctx.lineWidth = 1;
        NET.rr(ctx, x, y, Math.max(4, bw - 1), bh, 2); ctx.fill(); ctx.stroke();
        if (bw > 9) NET.text(ctx, bits[k], x + bw / 2, y + 17, { size: 8, align: 'center', color: '#e8f0fa', mono: true });
      }
      NET.text(ctx, api.t('شبكة', 'network') + ' ' + prefix + ' ' + api.t('بت', 'bits'), 30 + prefix * bw / 2, y - 8, { size: 9.5, align: 'center', color: '#37d6c2' });
      NET.text(ctx, api.t('جهاز', 'host') + ' ' + (32 - prefix) + ' ' + api.t('بت', 'bits'), 30 + (prefix + (32 - prefix) / 2) * bw, y - 8, { size: 9.5, align: 'center', color: '#f7b23f' });

      // الخط الزمني لعناوين الكتلة
      var ry = h * 0.55, rw = w - 60;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, 30, ry, rw, 24, 4); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.stroke();
      // الشبكة (أول) والبث (آخر) بلون مختلف
      ctx.fillStyle = 'rgba(55,214,194,.45)'; NET.rr(ctx, 30, ry, 6, 24, 3); ctx.fill();
      ctx.fillStyle = 'rgba(239,100,114,.55)'; NET.rr(ctx, 30 + rw - 6, ry, 6, 24, 3); ctx.fill();
      NET.text(ctx, NET.ip.toStr(c.n), 38, ry + 40, { size: 10, color: '#37d6c2', mono: true });
      NET.text(ctx, NET.ip.toStr(c.b), w - 38, ry + 40, { size: 10, align: 'right', color: '#ef6472', mono: true });
      if (c.hosts > 2) {
        NET.text(ctx, NET.ip.toStr(c.n + 1), 30 + rw * 0.18, ry - 6, { size: 9.5, color: 'rgba(200,215,235,.9)', mono: true });
        NET.text(ctx, NET.ip.toStr(c.b - 1), 30 + rw * 0.82, ry - 6, { size: 9.5, align: 'right', color: 'rgba(200,215,235,.9)', mono: true });
      }
      NET.text(ctx, api.t('الشبكة', 'network'), 34, ry + 56, { size: 9, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, api.t('البث', 'broadcast'), w - 34, ry + 56, { size: 9, align: 'right', color: 'rgba(147,166,192,.9)' });

      mNet.set(NET.ip.toStr(c.n));
      mBcast.set(NET.ip.toStr(c.b));
      mHosts.set(String(c.hosts));
      mMask.set(NET.ip.toStr(c.mask));
      fld.set([
        { k: api.t('العنوان', 'address'), v: ip },
        { k: api.t('القناع', 'mask'), v: NET.ip.toStr(c.mask) },
        { k: 'network', v: NET.ip.toStr(c.n) },
        { k: 'broadcast', v: NET.ip.toStr(c.b) },
        { k: api.t('المدى', 'range'), v: c.hosts > 2 ? NET.ip.toStr(c.n + 1) + ' – ' + NET.ip.toStr(c.b - 1) : api.t('نقطة لنقطة', 'point-to-point') }
      ], api.t('نتيجة الحساب', 'the arithmetic'));
    }

    var inp = api.ui.text(api.panel, {
      label: { ar: 'العنوان', en: 'Address' }, value: ip, maxLength: 15,
      oninput: function (v) { if (NET.ip.valid(v)) { ip = v; draw(); } }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'طول البادئة', en: 'Prefix length' }, min: 8, max: 32, step: 1, value: prefix,
      format: function (v) { return '/' + v; }, oninput: function (v) { prefix = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> عنوانين بيتحسبوا دائمًا: الشبكة (كل بتات الجهاز صفر) والبث (كلها واحد). كل اللي بينهم عناوين أجهزة — ولهذا العدد 2^n − 2.',
      '<b>Takeaway:</b> Two addresses are always reserved: the network with all host bits zero and the broadcast with all of them one. Everything between them is usable, which is where 2^n minus 2 comes from.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'subnetting', num: 24, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="6" rx="1.5"/><path d="M7 11v4M12 11v4M17 11v4"/><rect x="4.5" y="15" width="4" height="4" rx="1"/><rect x="9.5" y="15" width="4" height="4" rx="1"/><rect x="14.5" y="15" width="4" height="4" rx="1"/></svg>',
  title: { ar: 'قسّم شبكة /24 بأربع طرق', en: 'Split a /24 four ways' },
  subtitle: { ar: 'الاستلاف من بتات الجهاز', en: 'Borrowing host bits' },
  card: { ar: 'كل بتة بتستلفها من الجزء الخاص بالجهاز بتضاعف عدد الشبكات وتنصّف عدد الأجهزة. /24 بتبقى /26 = 4 شبكات × 62 جهاز.', en: 'Every bit you borrow from the host part doubles the number of networks and halves the hosts. A /24 becomes a /26: four networks of 62 hosts.' },
  fact: {
    ar: 'لتقسيم شبكة /24 (256 عنوان): لو عايز 4 شبكات، تستلف 2 بت (2² = 4) فتصبح /26. حجم كل شبكة = 2⁶ = 64 عنوان، والعناوين الصالحة 62. الشبكات: .0، .64، .128، .192. لو عايز 8 شبكات تستلف 3 بت → /27، كل واحدة 32 عنوان و30 صالح. القاعدة: عدد الشبكات = 2^s، وحجم الشبكة = 2^(32−p)، والعناوين الصالحة = الحجم − 2.',
    en: 'To split a /24 (256 addresses) into four networks you borrow two bits (2 squared is 4), giving a /26. Each subnet is 64 addresses with 62 usable. The four are .0, .64, .128 and .192. For eight networks you borrow three bits for a /27: 32 addresses each, 30 usable. The rules: subnets equal 2^s, block size equals 2^(32-p), and usable hosts equal the block size minus two.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الشبكات لـ8 وشوف البادئة بتزيد والحجم بيقل — نفس الـ256 عنوان.',
    en: '<b>Try this:</b> raise the count to eight and watch the prefix grow while the block shrinks: the same 256 addresses.'
  },
  schematic: true,
  source: { label: 'RFC 950 (subnetting), RFC 4632 (CIDR)', url: 'https://en.wikipedia.org/wiki/Subnetwork' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var subnets = 4, base = '192.168.1.0', basePrefix = 24;

    var mPrefix = api.metric({ label: { ar: 'البادئة', en: 'Prefix' }, unit: '' });
    var mSize = api.metric({ label: { ar: 'حجم الشبكة', en: 'Block' }, unit: 'B' });
    var mHosts = api.metric({ label: { ar: 'عناوين صالحة', en: 'Usable' }, unit: '' });
    var mBits = api.metric({ label: { ar: 'بتات مستلفة', en: 'Borrowed' }, unit: 'bit' });
    var fld = api.fields();

    function calc() {
      var s = Math.ceil(Math.log(subnets) / Math.LN2);
      var p = basePrefix + s;
      var size = Math.pow(2, 32 - p);
      return { s: s, p: p, size: size, hosts: size - 2 };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var b = NET.ip.toInt(base) || 0;
      var x0 = 30, x1 = w - 30, y = h * 0.36;
      var n = Math.pow(2, c.s);

      // شريط الـ/24 مقسّم
      var bw = (x1 - x0) / n;
      for (var i = 0; i < n; i++) {
        var x = x0 + i * bw;
        var col = i % 2 ? '#4aa8e0' : '#37d6c2';
        ctx.fillStyle = col + '2e'; ctx.strokeStyle = col; ctx.lineWidth = 1.2;
        NET.rr(ctx, x + 1, y, Math.max(3, bw - 2), 30, 3); ctx.fill(); ctx.stroke();
        var net = NET.ip.toStr((b + i * c.size) >>> 0);
        if (bw > 52) {
          NET.text(ctx, net, x + bw / 2, y + 48, { size: 8.5, align: 'center', color: 'rgba(200,215,235,.9)', mono: true });
          NET.text(ctx, '/' + c.p, x + bw / 2, y + 62, { size: 8.5, align: 'center', color: col, mono: true });
        }
      }
      if (bw <= 52) {
        // لو الشنات كتيرة نكتب تحت على سطرين
        for (var j = 0; j < n; j++) {
          var xx = x0 + (j / n) * (x1 - x0) + bw / 2;
          NET.text(ctx, NET.ip.toStr((b + j * c.size) >>> 0).split('.').slice(2).join('.'), xx, y + 46, { size: 8, align: 'center', color: 'rgba(200,215,235,.85)', mono: true });
        }
      }
      NET.text(ctx, base + '/' + basePrefix + ' = 256 ' + api.t('عنوان', 'addresses'), w / 2, 24,
        { size: 11, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, n + ' × /' + c.p + ' · ' + c.size + ' ' + api.t('عنوان لكل شبكة', 'addresses each'),
        w / 2, h - 16, { size: 10.5, align: 'center', color: '#37d6c2' });

      mPrefix.set('/' + c.p);
      mSize.set(String(c.size));
      mHosts.set(String(c.hosts));
      mBits.set(String(c.s));
      fld.set([
        { k: api.t('الشبكات', 'subnets'), v: String(n) },
        { k: api.t('بتات مستلفة', 'borrowed'), v: String(c.s) },
        { k: api.t('البادئة', 'prefix'), v: '/' + c.p },
        { k: api.t('القناع', 'mask'), v: NET.ip.toStr(NET.ip.maskInt(c.p)) },
        { k: api.t('أول شبكة', 'first'), v: NET.ip.toStr(b) + '/' + c.p },
        { k: api.t('آخر شبكة', 'last'), v: NET.ip.toStr((b + (n - 1) * c.size) >>> 0) + '/' + c.p }
      ], api.t('التقسيم', 'the split'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'عدد الشبكات', en: 'Subnets' },
      options: [{ value: 2, label: '2' }, { value: 4, label: '4' }, { value: 8, label: '8' }, { value: 16, label: '16' }],
      value: 4, onchange: function (v) { subnets = Number(v); draw(); }
    });
    api.ui.text(api.panel, {
      label: { ar: 'شبكة الأساس', en: 'Base network' }, value: base, maxLength: 15,
      oninput: function (v) { if (NET.ip.valid(v)) { base = v; draw(); } }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التقسيم استلاف بتات: كل بتة تضاعف الشبكات وتنصّف الأجهزة. الرقم اللي بتختاره هو عدد الشبكات، والباقي نتيجة حسابية.',
      '<b>Takeaway:</b> Subnetting is borrowing bits: each bit doubles the networks and halves the hosts. You pick the number of networks; the rest follows.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'vlsm', num: 25, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="12" height="5" rx="1"/><rect x="3" y="13" width="8" height="5" rx="1"/><rect x="13" y="13" width="8" height="5" rx="1"/></svg>',
  title: { ar: 'كل قسم بياخد على قدّه بالظبط', en: 'Every department gets exactly its size' },
  subtitle: { ar: 'VLSM: أقنعة بأطوال مختلفة', en: 'VLSM: variable-length masks' },
  card: { ar: 'لو قسمين محتاجين 100 و20 جهاز، تدّي الاتنين /25 معناه ضياع. VLSM بيدي كل قسم أصغر شبكة تكفيه، من الأكبر للأصغر.', en: 'Two departments needing 100 and 20 hosts should not both get a /25. VLSM gives each the smallest block that fits, largest first.' },
  fact: {
    ar: 'VLSM (RFC 1009) معناه استخدام أقنعة مختلفة داخل نفس الشبكة. الطريقة: رتّب الأقسام من الأكبر للأصغر، وادّي كل واحد أصغر بادئة تكفيه (2^h − 2 ≥ المطلوب)، وابدأ من أول عنوان متاح. مثال على 192.168.1.0/24: قسم 100 جهاز → /25 (126 صالح) من .0 لـ.127؛ قسم 50 → /26 (62) من .128 لـ.191؛ قسم 20 → /27 (30) من .192 لـ.223؛ والباقي .224/27 للربط بين الراوترات. لو رتّبت غلط (الصغير الأول) هتلاقي نفسك مش لاقي مكان للكبير.',
    en: 'VLSM (RFC 1009) means using different mask lengths inside one address space. Sort the departments largest first, give each the smallest prefix that fits (2^h minus 2 at least the requirement), and allocate from the lowest free address. On 192.168.1.0/24: 100 hosts gets a /25 with 126 usable from .0 to .127; 50 hosts gets a /26 with 62 from .128 to .191; 20 hosts gets a /27 with 30 from .192 to .223; the remaining .224/27 is left for router links. Allocate smallest first and you run out of contiguous space for the big one.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كبّر قسم العمليات لـ120 وشوف التوزيع بيتغيّر — الصغير بياخد مكانه بعد الكبير.',
    en: '<b>Try this:</b> grow the operations department to 120 and watch the layout change: the small blocks move out of the big one\'s way.'
  },
  schematic: true,
  source: { label: 'RFC 1009 §2.1 (variable-length subnet masks), RFC 4632', url: 'https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing#VLSM' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var depts = [
      { name: { ar: 'عمليات', en: 'Operations' }, need: 100 },
      { name: { ar: 'مبيعات', en: 'Sales' }, need: 50 },
      { name: { ar: 'إدارة', en: 'Admin' }, need: 20 }
    ];
    var base = '192.168.1.0';

    var mUsed = api.metric({ label: { ar: 'عناوين مستخدمة', en: 'Allocated' } });
    var mFree = api.metric({ label: { ar: 'فاضل', en: 'Left over' } });
    var mEff = api.metric({ label: { ar: 'كفاءة', en: 'Efficiency' }, unit: '%' });
    var mBlocks = api.metric({ label: { ar: 'شبكات', en: 'Blocks' } });
    var fld = api.fields();

    function plan() {
      var sorted = depts.slice().sort(function (a, b) { return b.need - a.need; });
      var b = NET.ip.toInt(base) || 0, cursor = b, out = [];
      sorted.forEach(function (d) {
        var h = 2;
        while (Math.pow(2, h) - 2 < d.need) h++;
        var p = 32 - h, size = Math.pow(2, h);
        // محاذاة المؤشر لحجم الشبكة
        cursor = Math.ceil((cursor - b) / size) * size + b;
        out.push({ name: d.name, need: d.need, p: p, size: size, net: cursor, bcast: cursor + size - 1 });
        cursor += size;
      });
      return { list: out, used: cursor - b };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var P = plan();
      var x0 = 30, x1 = w - 30, y = h * 0.34, full = 256;
      // شريط 256 عنوان
      var cols = ['#37d6c2', '#4aa8e0', '#f7b23f', '#9a8cf8', '#5bd97a'];
      ctx.fillStyle = 'rgba(12,22,36,.95)';
      NET.rr(ctx, x0, y, x1 - x0, 34, 4); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.stroke();
      P.list.forEach(function (L, i) {
        var sx = x0 + ((L.net - (NET.ip.toInt(base) || 0)) / full) * (x1 - x0);
        var sw = (L.size / full) * (x1 - x0);
        ctx.fillStyle = cols[i % cols.length] + '4d'; ctx.strokeStyle = cols[i % cols.length]; ctx.lineWidth = 1.2;
        NET.rr(ctx, sx + 1, y + 1, Math.max(3, sw - 2), 32, 3); ctx.fill(); ctx.stroke();
        if (sw > 60) {
          NET.text(ctx, api.pick(L.name), sx + sw / 2, y + 22, { size: 9.5, align: 'center', color: cols[i % cols.length] });
        }
        NET.text(ctx, '/' + L.p + ' · ' + L.size, sx + sw / 2, y + 50, { size: 8.5, align: 'center', color: 'rgba(200,215,235,.9)', mono: true });
        NET.text(ctx, NET.ip.toStr(L.net).split('.').slice(2).join('.'), sx + sw / 2, y + 64, { size: 8.5, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      });

      // جدول التوزيع
      var ty = h * 0.72;
      P.list.forEach(function (L, i) {
        var yy = ty + i * 16;
        NET.text(ctx, api.pick(L.name), x0, yy, { size: 9.5, color: cols[i % cols.length] });
        NET.text(ctx, NET.ip.toStr(L.net) + '/' + L.p + '  →  ' + NET.ip.toStr(L.bcast), x1, yy,
          { size: 9.5, align: 'right', color: 'rgba(200,215,235,.9)', mono: true });
      });

      mUsed.set(String(P.used));
      mFree.set(String(256 - P.used));
      mEff.set((depts.reduce(function (a, d) { return a + d.need; }, 0) / 256 * 100).toFixed(0));
      mBlocks.set(String(P.list.length));
      fld.set(P.list.map(function (L) {
        return { k: api.pick(L.name), v: NET.ip.toStr(L.net) + '/' + L.p, note: L.need + ' → ' + (L.size - 2) };
      }), api.t('التوزيع', 'allocation'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عمليات', en: 'Operations' }, min: 10, max: 120, step: 5, value: 100,
      oninput: function (v) { depts[0].need = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'مبيعات', en: 'Sales' }, min: 5, max: 60, step: 5, value: 50,
      oninput: function (v) { depts[1].need = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'إدارة', en: 'Admin' }, min: 2, max: 30, step: 2, value: 20,
      oninput: function (v) { depts[2].need = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التوزيع من الأكبر للأصغر هو اللي بيضمن إن كل قسم ياخد بلوك متصل بحجمه. الترتيب مش تفصيلة، هو اللي بيمنع التصادم.',
      '<b>Takeaway:</b> Allocating largest first is what guarantees every department a contiguous block of its own size. The order is not a detail; it is what prevents overlap.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'host-math', num: 26, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 5v14M19 5v14M5 9h14M5 15h14" opacity=".5"/><circle cx="9" cy="9" r="1.6"/><circle cx="15" cy="15" r="1.6"/></svg>',
  title: { ar: 'ليه 2^n ناقص اتنين؟', en: 'Why two to the n minus two?' },
  subtitle: { ar: 'عدّ العناوين الصالحة', en: 'Counting usable addresses' },
  card: { ar: 'كل شبكة بتفقد عنوانين: أول واحد اسم الشبكة، وآخر واحد بث. والباقي أجهزة — ما عدا /31 و/32 اللي ليهم قواعد خاصة.', en: 'Every subnet loses two addresses: the first names the network, the last is broadcast. The rest are hosts, except /31 and /32 which have their own rules.' },
  fact: {
    ar: 'شبكة /24 فيها 256 عنوان: .0 اسم الشبكة و.255 بث، فالصالح 254 = 2⁸ − 2. /30 فيها 4 عناوين → 2 صالح، ولهذا هي شائعة في وصلات الراوترات. لكن RFC 3021 سمح بـ/31 (عنوانين، بدون بث) لوصلات النقطة لنقطة، و/32 لعنوان واحد (مسار مضيف أو loopback). ملاحظة عملية: عناوين كتير بتضيع أكتر من كده — البوابة والـDHCP scope reservations بياكلوا من الـ254.',
    en: 'A /24 holds 256 addresses: .0 names the network and .255 is broadcast, leaving 254, which is 2^8 minus 2. A /30 holds four addresses and two usable ones, which is why it is common on router links. RFC 3021 then allowed a /31 with two addresses and no broadcast for point-to-point links, and a /32 for a single host route or loopback. In practice more than two get consumed: the gateway and DHCP reservations come out of those 254.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك البادئة لـ31 و32 وشوف القاعدة بتتغيّر — مفيش بث في /31.',
    en: '<b>Try this:</b> drag the prefix to 31 and 32 and watch the rule change: no broadcast on a /31.'
  },
  schematic: true,
  source: { label: 'RFC 950, RFC 3021 (/31 point-to-point), RFC 4632', url: 'https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var prefix = 24;

    var mSize = api.metric({ label: { ar: 'حجم الكتلة', en: 'Block' } });
    var mUsable = api.metric({ label: { ar: 'صالحة', en: 'Usable' } });
    var mReserved = api.metric({ label: { ar: 'محجوزة', en: 'Reserved' } });
    var mNote = api.metric({ label: { ar: 'القاعدة', en: 'Rule' }, unit: '' });
    var fld = api.fields();

    function calc() {
      var size = Math.pow(2, 32 - prefix);
      var usable, reserved, rule;
      if (prefix === 32) { usable = 1; reserved = 0; rule = api.t('مسار مضيف', 'host route'); }
      else if (prefix === 31) { usable = 2; reserved = 0; rule = api.t('نقطة لنقطة RFC 3021', 'point-to-point RFC 3021'); }
      else { usable = size - 2; reserved = 2; rule = api.t('شبكة + بث', 'network + broadcast'); }
      return { size: size, usable: usable, reserved: reserved, rule: rule };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 30, x1 = w - 30, y = h * 0.34;
      // الكتلة كمربعات صغيرة (بحد أقصى 64 مربع مرسوم)
      var n = Math.min(64, c.size);
      var bw = (x1 - x0) / n;
      for (var i = 0; i < n; i++) {
        var reserved = (prefix <= 30) && (i === 0 || i === n - 1);
        ctx.fillStyle = reserved ? 'rgba(239,100,114,.45)' : 'rgba(55,214,194,.35)';
        ctx.strokeStyle = reserved ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1;
        NET.rr(ctx, x0 + i * bw + 1, y, Math.max(3, bw - 2), 28, 2); ctx.fill(); ctx.stroke();
      }
      NET.text(ctx, api.t('أخضر: صالح للأجهزة · أحمر: محجوز', 'green: usable · red: reserved'),
        w / 2, y + 52, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });
      if (c.size > 64) NET.text(ctx, api.t('(مرسوم 64 مربع فقط من', '(showing 64 of') + ' ' + c.size + ')',
        w / 2, y + 70, { size: 9, align: 'center', color: 'rgba(107,128,155,.9)' });

      mSize.set(String(c.size));
      mUsable.set(String(c.usable));
      mReserved.set(String(c.reserved));
      mNote.set(c.rule);
      fld.set([
        { k: api.t('البادئة', 'prefix'), v: '/' + prefix },
        { k: '2^(32-p)', v: String(c.size) },
        { k: api.t('الصالح', 'usable'), v: String(c.usable) },
        { k: api.t('المحجوز', 'reserved'), v: String(c.reserved) },
        { k: api.t('القاعدة', 'rule'), v: c.rule }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'طول البادئة', en: 'Prefix length' }, min: 22, max: 32, step: 1, value: prefix,
      format: function (v) { return '/' + v; }, oninput: function (v) { prefix = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> 2^n − 2 هي القاعدة الافتراضية، لكن المعايير استثنت /31 و/32. في التخطيط الحقيقي، احسب البوابة والاحتياطي كمان مش بس الشبكة والبث.',
      '<b>Takeaway:</b> 2^n minus 2 is the default rule, with /31 and /32 as standard exceptions. In real planning, count the gateway and reservations too, not just the network and broadcast.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'private-ranges', num: 27, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h16" opacity=".4"/><rect x="5" y="6" width="6" height="5" rx="1"/><rect x="13" y="13" width="6" height="5" rx="1"/></svg>',
  title: { ar: 'عناوين مش بتطلع على الإنترنت', en: 'Addresses that never leave the building' },
  subtitle: { ar: 'النطاقات الخاصة RFC 1918', en: 'The RFC 1918 private ranges' },
  card: { ar: 'ثلاثة نطاقات محجوزة للاستخدام الداخلي: 10/8 و172.16/12 و192.168/16. أي شبكة في العالم بتستخدمها، وده مش تعارض لأنها مش بتتوجّه.', en: 'Three ranges are reserved for internal use: 10/8, 172.16/12 and 192.168/16. Every network on earth uses them, which is not a conflict because they are never routed.' },
  fact: {
    ar: 'RFC 1918 حجز: 10.0.0.0/8 (16.7 مليون عنوان)، 172.16.0.0/12 (من 172.16 لـ172.31، مليون عنوان)، 192.168.0.0/16 (65,536). الراوترات على الإنترنت بترفض توجيهها (bogon filtering)، فالتكرار مش مشكلة. الخروج بيحصل بـNAT. نطاقات تانية متخصصة: 100.64/10 لـCGNAT (RFC 6598)، 169.254/16 لـlink-local (RFC 3927)، و127/8 للـloopback.',
    en: 'RFC 1918 reserved 10.0.0.0/8 with 16.7 million addresses, 172.16.0.0/12 covering 172.16 through 172.31 with a million, and 192.168.0.0/16 with 65,536. Internet routers refuse to forward them through bogon filtering, so the repetition is harmless, and NAT provides the exit. Other special ranges: 100.64/10 for carrier-grade NAT (RFC 6598), 169.254/16 link-local (RFC 3927) and 127/8 loopback.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب 8.8.8.8 وشوف إنه عام، وبعدين 172.20.5.4 — ده خاص رغم إنه مش 192.168.',
    en: '<b>Try this:</b> type 8.8.8.8 and see it is public, then 172.20.5.4, which is private even though it is not 192.168.'
  },
  schematic: true,
  source: { label: 'RFC 1918, RFC 6598 (CGNAT), RFC 3927 (link-local)', url: 'https://en.wikipedia.org/wiki/Private_network' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var ip = '192.168.1.10';
    var RANGES = [
      { cidr: '10.0.0.0/8', net: '10.0.0.0', p: 8, ar: 'النطاق الكبير', en: 'the big one' },
      { cidr: '172.16.0.0/12', net: '172.16.0.0', p: 12, ar: 'الوسط', en: 'the middle' },
      { cidr: '192.168.0.0/16', net: '192.168.0.0', p: 16, ar: 'البيتي', en: 'the home one' },
      { cidr: '100.64.0.0/10', net: '100.64.0.0', p: 10, ar: 'مشغّل CGNAT', en: 'carrier NAT' },
      { cidr: '169.254.0.0/16', net: '169.254.0.0', p: 16, ar: 'وصلة محلية', en: 'link-local' },
      { cidr: '127.0.0.0/8', net: '127.0.0.0', p: 8, ar: 'الذاتي', en: 'loopback' }
    ];

    var mKind = api.metric({ label: { ar: 'النوع', en: 'Scope' }, unit: '' });
    var mRange = api.metric({ label: { ar: 'النطاق', en: 'Range' }, unit: '' });
    var mCount = api.metric({ label: { ar: 'عناوين', en: 'Addresses' } });
    var mRoute = api.metric({ label: { ar: 'التوجيه', en: 'Routed?' }, unit: '' });
    var fld = api.fields();

    function classify(v) {
      var i = NET.ip.toInt(v);
      if (i === null) return null;
      for (var k = 0; k < RANGES.length; k++) {
        var R = RANGES[k];
        if (NET.ip.inNet(i, NET.ip.toInt(R.net), R.p)) return R;
      }
      return null;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var hit = classify(ip);
      var y = 30, rowH = Math.min(34, (h - 60) / RANGES.length);
      RANGES.forEach(function (R, i) {
        var on = hit && hit.cidr === R.cidr;
        ctx.fillStyle = on ? 'rgba(55,214,194,.22)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? '#37d6c2' : 'rgba(120,160,200,.22)'; ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, 24, y + i * rowH, w - 48, rowH - 6, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, R.cidr, 34, y + i * rowH + rowH / 2, { size: 11, color: on ? '#37d6c2' : 'rgba(200,215,235,.9)', mono: true });
        NET.text(ctx, api.pick({ ar: R.ar, en: R.en }), w - 34, y + i * rowH + rowH / 2,
          { size: 10, align: 'right', color: on ? '#37d6c2' : 'rgba(147,166,192,.85)' });
      });
      NET.text(ctx, ip + ' → ' + (hit ? api.t('خاص', 'private') : api.t('عام', 'public')), w / 2, h - 8,
        { size: 11.5, align: 'center', color: hit ? '#f7b23f' : '#5bd97a' });

      mKind.set(hit ? api.t('خاص', 'private') : api.t('عام', 'public'));
      mRange.set(hit ? hit.cidr : '—');
      mCount.set(hit ? Math.pow(2, 32 - hit.p).toLocaleString('en-US') : '—');
      mRoute.set(hit ? api.t('لأ', 'no') : api.t('نعم', 'yes'));
      fld.set([
        { k: api.t('العنوان', 'address'), v: ip },
        { k: api.t('النطاق', 'range'), v: hit ? hit.cidr : api.t('عام', 'public') },
        { k: api.t('الخروج', 'exit'), v: hit ? 'NAT' : api.t('مباشر', 'direct') }
      ], api.t('التصنيف', 'classification'));
    }

    api.ui.text(api.panel, {
      label: { ar: 'العنوان', en: 'Address' }, value: ip, maxLength: 15,
      oninput: function (v) { if (NET.ip.valid(v)) { ip = v; draw(); } }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'أمثلة', en: 'Examples' },
      options: [{ value: '10.5.5.5', label: '10/8' }, { value: '172.20.5.4', label: '172.16/12' }, { value: '192.168.1.10', label: '192.168' }, { value: '8.8.8.8', label: 'public' }],
      value: '192.168.1.10', onchange: function (v) { ip = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> العناوين الخاصة هي اللي خلّت الإنترنت يعيش بعد ما العناوين خلصت. تكرارها آمن لأنها مش بتتوجّه، والثمن إن كل خروج محتاج NAT.',
      '<b>Takeaway:</b> Private addressing is what kept the Internet alive after the addresses ran out. Repetition is safe because they are never routed, and the price is that every exit needs NAT.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'special-addresses', num: 28, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 8v5M12 16.2v.2"/></svg>',
  title: { ar: 'عناوين ليها معنى خاص', en: 'Addresses with a special meaning' },
  subtitle: { ar: '0.0.0.0 و127 و169.254 وغيرها', en: '0.0.0.0, 127, 169.254 and friends' },
  card: { ar: 'فيه عناوين مش بتدل على جهاز: 0.0.0.0 معناها «أنا مش عارف»، و127 شبكتك نفسها، و169.254 معناها «ملقيتش DHCP».', en: 'Some addresses never point at a host: 0.0.0.0 means "I do not know", 127 is yourself, and 169.254 means "no DHCP answer".' },
  fact: {
    ar: '0.0.0.0/8: «هذا المضيف، أي واجهة» — بيستخدم كعنوان مصدر قبل الحصول على عنوان، وكـ«كل العناوين» في قواعد التوجيه. 127.0.0.0/8: الـloopback، وأي عنوان فيه بيرجع للجهاز نفسه (127.0.0.1 الأشهر). 169.254.0.0/16: link-local، بيظهر لما DHCP ميردّش (APIPA في ويندوز) — وده علامة تشخيص شهيرة. 224.0.0.0/4: بث جماعي (multicast). 240.0.0.0/4: محجوز. 255.255.255.255: بث محدود، مش بيخرج من الشبكة المحلية أبدًا.',
    en: '0.0.0.0/8 means this host on any interface: a source address before one is assigned, and "any" in routing rules. 127.0.0.0/8 is loopback, where every address returns to the machine itself. 169.254.0.0/16 is link-local, which appears when DHCP does not answer, the famous Windows APIPA symptom. 224.0.0.0/4 is multicast, 240.0.0.0/4 is reserved, and 255.255.255.255 is limited broadcast, which never leaves the local link.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار 169.254 وشوف القصة: الجهاز مالوش عنوان، فبيخترع واحد ويفضل معزول.',
    en: '<b>Try this:</b> pick 169.254 and read the story: no address, so the host invents one and stays isolated.'
  },
  schematic: true,
  source: { label: 'RFC 5735 / RFC 6890 (special-purpose registry), RFC 3927 (APIPA)', url: 'https://en.wikipedia.org/wiki/Reserved_IP_addresses' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var ITEMS = [
      { a: '0.0.0.0', ar: '«أنا مش عارف» — مصدر قبل العنوان، أو «أي واجهة»', en: '"I do not know" — a source before an address, or "any interface"', c: '#37d6c2' },
      { a: '127.0.0.1', ar: 'الجهاز نفسه — لوحة الشبكة الداخلية', en: 'the machine itself — the internal network card', c: '#4aa8e0' },
      { a: '169.254.x.x', ar: 'مفيش رد DHCP — عنوان مخترع ومعزول', en: 'no DHCP answer — an invented, isolated address', c: '#f7b23f' },
      { a: '224.0.0.0/4', ar: 'بث جماعي — مجموعة مستمعين مش جهاز', en: 'multicast — a group of listeners, not a host', c: '#9a8cf8' },
      { a: '255.255.255.255', ar: 'بث محدود — ما بيخرجش من الشبكة المحلية', en: 'limited broadcast — never leaves the local link', c: '#ef6472' },
      { a: '240.0.0.0/4', ar: 'محجوز للمستقبل — ممنوع استخدامه', en: 'reserved for the future — not to be used', c: '#6b809b' }
    ];
    var idx = 2;

    var mKind = api.metric({ label: { ar: 'النوع', en: 'Kind' }, unit: '' });
    var mUse = api.metric({ label: { ar: 'الاستخدام', en: 'Use' }, unit: '' });
    var mFrom = api.metric({ label: { ar: 'مصدر صالح', en: 'Valid source' }, unit: '' });
    var mDest = api.metric({ label: { ar: 'وجهة صالحة', en: 'Valid destination' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var it = ITEMS[idx];
      var y = 26, rowH = Math.min(30, (h - 70) / ITEMS.length);
      ITEMS.forEach(function (T, i) {
        var on = i === idx;
        ctx.fillStyle = on ? T.c + '2e' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? T.c : 'rgba(120,160,200,.2)'; ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, 22, y + i * rowH, w - 44, rowH - 5, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, T.a, 32, y + i * rowH + rowH / 2, { size: 10.5, color: on ? T.c : 'rgba(200,215,235,.85)', mono: true });
        NET.text(ctx, api.pick(T), w - 32, y + i * rowH + rowH / 2,
          { size: 9, align: 'right', color: on ? T.c : 'rgba(147,166,192,.8)' });
      });

      var src = idx === 0 ? api.t('نعم (قبل التعيين)', 'yes, before assignment') : idx === 4 || idx === 3 ? api.t('لأ', 'no') : api.t('لأ', 'no');
      var dst = idx === 3 || idx === 4 ? api.t('نعم', 'yes') : idx === 2 ? api.t('محلي فقط', 'local only') : api.t('لأ', 'no');
      mKind.set(idx === 3 ? api.t('مجموعة', 'group') : idx === 4 ? api.t('بث', 'broadcast') : api.t('مضيف', 'host'));
      mUse.set(api.t('خاص', 'special'));
      mFrom.set(src);
      mDest.set(dst);
      fld.set([
        { k: api.t('العنوان', 'address'), v: it.a },
        { k: api.t('المعنى', 'meaning'), v: api.pick(it) },
        { k: api.t('كمصدر', 'as source'), v: src },
        { k: api.t('كوجهة', 'as destination'), v: dst }
      ], api.t('التفصيل', 'detail'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'العنوان', en: 'Address' }, min: 0, max: ITEMS.length - 1, step: 1, value: idx,
      format: function (v) { return ITEMS[v].a; }, oninput: function (v) { idx = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مش كل رقم شكله IP معناه جهاز. 169.254 على شاشتك = مشكلة DHCP، و127 = نفسك، و0.0.0.0 = لسه مفيش عنوان. اقرأ العنوان قبل ما تشخّص.',
      '<b>Takeaway:</b> Not every address that looks like an IP is a machine. 169.254 on your screen is a DHCP problem, 127 is yourself, 0.0.0.0 is no address yet. Read the address before diagnosing.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'cidr-aggregation', num: 29, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h6M4 12h6M4 17h6"/><path d="M14 12h6M17 9l3 3-3 3" opacity=".7"/></svg>',
  title: { ar: 'أربع شبكات بتتجمّع في مسار واحد', en: 'Four networks collapse into one route' },
  subtitle: { ar: 'تجميع المسارات CIDR', en: 'CIDR route summarisation' },
  card: { ar: 'لو عندك .0 و.1 و.2 و.3، الأربعة مع بعض = .0/22. سطر واحد في جدول التوجيه بدل أربعة — ده اللي بيخلي الإنترنت يقدر يكبر.', en: 'Four adjacent /24s — .0, .1, .2, .3 — are exactly .0/22. One routing line instead of four, which is what let the Internet keep growing.' },
  fact: {
    ar: 'التجميع ممكن بس لو الشبكات متجاورة ومحاذية للحدود الصحيحة. مثال: 192.168.0.0/24 و192.168.1.0/24 بيتجمّعوا في /23 لأن الفرق في البت الـ23 بس. أربعة /24 (0..3) بيتجمّعوا في /22، وثمانية في /21. لو عندك 0,1,2,4 مش هتتجمع في مسار واحد لأن 2 و4 مش متجاورين — لازم تجمّع (0,1,2,3) في /22 وتضيف 4 لوحده. القاعدة: البادئة الأقصر لازم تغطي كل العناوين بالظبط من غير زيادة.',
    en: 'Summarisation works only for adjacent blocks aligned to the right boundary. 192.168.0.0/24 and 192.168.1.0/24 merge into a /23 because they differ only in the 23rd bit; four /24s (0 through 3) merge into a /22 and eight into a /21. Blocks 0, 1, 2 and 4 do not merge, because 4 breaks the adjacency: 0-3 becomes a /22 and 4 stays on its own. The rule is that the shorter prefix must cover exactly those addresses, no more.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار 4 شبكات وشوف البادئة بتبقى /22، وبعدين 8 شبكات → /21.',
    en: '<b>Try this:</b> pick four blocks and watch the prefix become a /22, then eight blocks and it becomes a /21.'
  },
  schematic: true,
  source: { label: 'RFC 1519 / RFC 4632 (CIDR, aggregation)', url: 'https://en.wikipedia.org/wiki/Supernetwork' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var count = 4, base = '192.168.0.0';

    var mPrefix = api.metric({ label: { ar: 'البادئة المجمّعة', en: 'Summary' }, unit: '' });
    var mCover = api.metric({ label: { ar: 'عناوين مغطّاة', en: 'Covered' } });
    var mLines = api.metric({ label: { ar: 'أسطر التوجيه', en: 'Route lines' } });
    var mSave = api.metric({ label: { ar: 'التوفير', en: 'Saved' }, unit: '%' });
    var fld = api.fields();

    function calc() {
      var bits = Math.ceil(Math.log(count) / Math.LN2);
      var p = 24 - bits;
      var covered = Math.pow(2, 32 - p);
      return { bits: bits, p: p, covered: covered, lines: 1, save: (1 - 1 / count) * 100 };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var b = NET.ip.toInt(base) || 0;
      var x0 = 30, x1 = w - 30, y = h * 0.36;
      var total = c.covered;
      var bw = (x1 - x0) / total * 64; // نرسم 64 مربع كحد أقصى

      // الشبكات الأصلية
      for (var i = 0; i < count; i++) {
        var sx = x0 + (i / total) * (x1 - x0) * 1;
        var sw = (256 / total) * (x1 - x0);
        ctx.fillStyle = 'rgba(55,214,194,.35)'; ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.1;
        NET.rr(ctx, sx + 1, y, Math.max(4, sw - 2), 26, 3); ctx.fill(); ctx.stroke();
        if (sw > 40) NET.text(ctx, '/' + 24, sx + sw / 2, y + 17, { size: 8.5, align: 'center', color: '#37d6c2', mono: true });
      }
      // القوس المجمّع
      ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(x0, y - 10); ctx.lineTo(x0 + (count / total) * (x1 - x0), y - 10); ctx.stroke();
      NET.text(ctx, NET.ip.toStr(b) + '/' + c.p, x0 + (count / total) * (x1 - x0) / 2, y - 16,
        { size: 11, align: 'center', color: '#f7b23f', mono: true });

      NET.text(ctx, count + ' × /24  →  1 × /' + c.p, w / 2, h - 30, { size: 12, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, api.t('أسطر التوجيه: 4 قبل، 1 بعد', 'routing lines: 4 before, 1 after'), w / 2, h - 12,
        { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mPrefix.set('/' + c.p);
      mCover.set(String(c.covered));
      mLines.set('1');
      mSave.set(c.save.toFixed(0));
      fld.set([
        { k: api.t('الأصل', 'originals'), v: count + ' × /24' },
        { k: api.t('بتات مشتركة', 'shared bits'), v: String(c.bits) },
        { k: api.t('الملخّص', 'summary'), v: NET.ip.toStr(b) + '/' + c.p },
        { k: api.t('القناع', 'mask'), v: NET.ip.toStr(NET.ip.maskInt(c.p)) },
        { k: api.t('مغطّى', 'covered'), v: String(c.covered) + ' ' + api.t('عنوان', 'addresses') }
      ], api.t('التجميع', 'summarisation'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'عدد الشبكات', en: 'Blocks' },
      options: [{ value: 2, label: '2' }, { value: 4, label: '4' }, { value: 8, label: '8' }, { value: 16, label: '16' }],
      value: 4, onchange: function (v) { count = Number(v); draw(); }
    });
    api.ui.text(api.panel, {
      label: { ar: 'أول شبكة', en: 'First block' }, value: base, maxLength: 15,
      oninput: function (v) { if (NET.ip.valid(v)) { base = v; draw(); } }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التجميع بيقلّل حجم جداول التوجيه، وبيمنع الشبكة من التفكّك. أي شبكة جديدة لازم تتظبط على الحدود عشان تقدر تتجمّع.',
      '<b>Takeaway:</b> Aggregation shrinks routing tables and keeps the network from fragmenting. New blocks have to be aligned to the right boundaries so they can be summarised later.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'longest-prefix', num: 30, category: 'addressing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h11M4 18h6"/></svg>',
  title: { ar: 'أطول بادئة بتفوز', en: 'The most specific route wins' },
  subtitle: { ar: 'مطابقة أطول بادئة', en: 'Longest prefix match' },
  card: { ar: 'لو العنوان مطابق لثلاث مسارات، الراوتر بيختار الأطول مش الأقصر ولا الأقدم. 192.168.1.77/32 أقرب من 192.168.0.0/16.', en: 'When three routes match, the router picks the longest, not the shortest or the oldest. A /32 for one address beats a /16 for a whole range.' },
  fact: {
    ar: 'الراوتر بيدوّر على كل المسارات اللي بتغطي عنوان الوجهة، ويختار اللي بادئته أطول (أكتر بتات مطابقة). لو فيه اتنين بنفس الطول، بيستخدم metric أو administrative distance. المسار الافتراضي 0.0.0.0/0 أطول بادئة ممكنة هي الأقصر، فهو آخر حل. مثال: 192.168.1.77 يطابق 0.0.0.0/0 و192.168.0.0/16 و192.168.1.0/24 و192.168.1.77/32 — الفايز الأخير لأن بادئته 32.',
    en: 'A router looks at every route that covers the destination and chooses the one with the longest prefix, the most matching bits. Ties are broken by metric or administrative distance. The default route 0.0.0.0/0 is the shortest possible prefix, so it is always the last resort. Take 192.168.1.77: it matches 0.0.0.0/0, 192.168.0.0/16, 192.168.1.0/24 and 192.168.1.77/32, and the /32 wins.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر عنوان الوجهة لـ192.168.5.9 — المسار /24 مش بيغطيه، فالفايز بيبقى /16.',
    en: '<b>Try this:</b> change the destination to 192.168.5.9: the /24 no longer covers it, so the /16 wins.'
  },
  schematic: true,
  source: { label: 'RFC 1812 §5.2.4.3 (longest match), RFC 4632', url: 'https://en.wikipedia.org/wiki/Longest_prefix_match' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var dst = '192.168.1.77';
    var ROUTES = [
      { net: '0.0.0.0', p: 0, via: 'ISP', col: '#6b809b' },
      { net: '192.168.0.0', p: 16, via: 'core-rtr', col: '#4aa8e0' },
      { net: '192.168.1.0', p: 24, via: 'floor-sw', col: '#9a8cf8' },
      { net: '192.168.1.77', p: 32, via: 'this-host', col: '#37d6c2' }
    ];

    var mWinner = api.metric({ label: { ar: 'المسار الفايز', en: 'Winner' }, unit: '' });
    var mBits = api.metric({ label: { ar: 'بتات مطابقة', en: 'Matched bits' } });
    var mCount = api.metric({ label: { ar: 'مسارات مطابقة', en: 'Matches' } });
    var mHop = api.metric({ label: { ar: 'القفزة التالية', en: 'Next hop' }, unit: '' });
    var fld = api.fields();

    function matches() {
      var d = NET.ip.toInt(dst);
      if (d === null) return [];
      return ROUTES.filter(function (r) { return NET.ip.inNet(d, NET.ip.toInt(r.net), r.p); });
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var m = matches();
      var best = m.slice().sort(function (a, b) { return b.p - a.p; })[0];
      var y = 34, rowH = 30;

      ROUTES.forEach(function (r, i) {
        var hit = m.indexOf(r) >= 0, win = best && best.net === r.net;
        ctx.fillStyle = win ? 'rgba(55,214,194,.22)' : hit ? 'rgba(120,160,200,.10)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = win ? '#37d6c2' : hit ? 'rgba(147,166,192,.5)' : 'rgba(120,160,200,.18)';
        ctx.lineWidth = win ? 1.9 : 1;
        NET.rr(ctx, 22, y + i * rowH, w - 44, rowH - 5, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, r.net + '/' + r.p, 32, y + i * rowH + rowH / 2, { size: 10.5, color: win ? '#37d6c2' : 'rgba(200,215,235,.9)', mono: true });
        NET.text(ctx, 'via ' + r.via, w - 32, y + i * rowH + rowH / 2,
          { size: 9.5, align: 'right', color: win ? '#37d6c2' : 'rgba(147,166,192,.85)', mono: true });
        if (hit) NET.text(ctx, api.t('مطابق', 'match'), w - 130, y + i * rowH + rowH / 2,
          { size: 9, align: 'right', color: win ? '#5bd97a' : 'rgba(147,166,192,.7)' });
      });

      NET.text(ctx, api.t('الوجهة', 'destination') + ': ' + dst, w / 2, h - 14,
        { size: 11.5, align: 'center', color: '#e8f0fa', mono: true });

      mWinner.set(best ? best.net + '/' + best.p : '—');
      mBits.set(best ? String(best.p) : '0');
      mCount.set(String(m.length));
      mHop.set(best ? best.via : '—');
      fld.set(m.map(function (r) {
        return { k: r.net + '/' + r.p, v: 'via ' + r.via, note: r.p + ' bits' };
      }), api.t('المسارات المطابقة', 'matching routes'));
    }

    api.ui.text(api.panel, {
      label: { ar: 'عنوان الوجهة', en: 'Destination' }, value: dst, maxLength: 15,
      oninput: function (v) { if (NET.ip.valid(v)) { dst = v; draw(); } }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'أمثلة', en: 'Examples' },
      options: [{ value: '192.168.1.77', label: '/32' }, { value: '192.168.1.5', label: '/24' }, { value: '192.168.5.9', label: '/16' }, { value: '8.8.8.8', label: 'ISP' }],
      value: '192.168.1.77', onchange: function (v) { dst = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التوجيه بيختار الأخصّ مش الأقرب. عشان كده المسار الافتراضي بيبقى آخر حل، والبادئة الأطول بتسرق الترافيك من الأقصر بدون ما تلغيه.',
      '<b>Takeaway:</b> Routing picks the most specific, not the nearest. That is why the default route is the last resort, and why a longer prefix steals traffic from a shorter one without deleting it.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'static-route', num: 31, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18h4V9h4V5h8"/><circle cx="4" cy="18" r="1.8"/><circle cx="20" cy="5" r="1.8"/></svg>',
  title: { ar: 'مسار ثابت: قرار مكتوب بإيدك', en: 'A static route: a decision written by hand' },
  subtitle: { ar: 'القفزة التالية', en: 'The next hop' },
  card: { ar: 'المسار الثابت بيقول: أي عنوان في النطاق ده، ابعته للجار الفلاني. مفيش تفاوض ومفيش تعلّم — بسيط وبيتكسر لو الجار وقع.', en: 'A static route says: anything in this range goes to that neighbour. No negotiation, no learning — simple, and it breaks when the neighbour dies.' },
  fact: {
    ar: 'المسار الثابت بيتكتب بصيغة: «الشبكة/البادئة عن طريق القفزة التالية». القفزة التالية لازم تكون في شبكة متصلة مباشرة (reachable)، لأن الراوتر محتاج يعرف عنوان MAC بتاعها. مثال: ip route 10.20.0.0/16 via 192.168.1.1. عيوبه: مفيش اكتشاف للأعطال، وكل تغيير بيتعمل بالإيد. ميزته: تحكّم كامل ومفيش رسائل توجيه بتاكل من السعة — عشان كده بيستخدم في المسارات الافتراضية وفي الأطراف.',
    en: 'A static route is written as network/prefix via next hop, and the next hop must be reachable on a directly connected subnet, because the router needs a MAC address for it: for example ip route 10.20.0.0/16 via 192.168.1.1. The downsides are no failure detection and every change made by hand. The upside is total control and no routing protocol traffic eating capacity, which is why static routes still own default routes and network edges.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل وصلة الجار وشوف المسار بيفضل موجود والترافيك بيضيع — المسار الثابت مش بيعرف إن الجار مات.',
    en: '<b>Try this:</b> cut the neighbour link: the route stays in the table and traffic dies, because a static route never learns the neighbour is gone.'
  },
  schematic: true,
  source: { label: 'RFC 1812 §5 (route selection), RFC 4632', url: 'https://en.wikipedia.org/wiki/Static_routing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var linkUp = true;

    var mRoute = api.metric({ label: { ar: 'المسار', en: 'Route' }, unit: '' });
    var mNext = api.metric({ label: { ar: 'القفزة', en: 'Next hop' }, unit: '' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'Reachability' }, unit: '' });
    var mLoss = api.metric({ label: { ar: 'الترافيك', en: 'Traffic' }, unit: '%' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.42;
      var x0 = 60, x1 = w * 0.36, x2 = w * 0.64, x3 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مصدر', 'source'), sub: '192.168.1.10' });
      NET.dev(ctx, x1, y, 'router', { r: 15, color: '#9a8cf8', label: 'R1', sub: '192.168.1.1' });
      NET.dev(ctx, x2, y, 'router', { r: 15, color: linkUp ? '#f7b23f' : '#6b809b', label: 'R2', sub: '10.20.0.1' });
      NET.dev(ctx, x3, y, 'server', { r: 13, color: '#5bd97a', label: api.t('هدف', 'target'), sub: '10.20.5.9' });

      NET.link(ctx, x0 + 16, y, x1 - 17, y, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, x1 + 17, y, x2 - 17, y, { color: linkUp ? 'rgba(247,178,63,.85)' : 'rgba(239,100,114,.5)', width: linkUp ? 2 : 1.4, dash: linkUp ? null : [4, 4] });
      NET.link(ctx, x2 + 17, y, x3 - 16, y, { color: linkUp ? 'rgba(120,160,200,.45)' : 'rgba(120,160,200,.2)' });

      if (linkUp) NET.pkt(ctx, (x1 + x2) / 2, y - 22, '10.20.0.0/16', { color: '#f7b23f', w: 96, h: 17 });
      else {
        var bx = (x1 + x2) / 2;
        ctx.strokeStyle = '#ef6472'; ctx.lineWidth = 2.2;
        ctx.beginPath(); ctx.moveTo(bx - 10, y - 10); ctx.lineTo(bx + 10, y + 10); ctx.moveTo(bx + 10, y - 10); ctx.lineTo(bx - 10, y + 10); ctx.stroke();
      }

      NET.text(ctx, linkUp ? api.t('المسار شغّال: 10.20.0.0/16 عبر 192.168.1.1', 'route up: 10.20.0.0/16 via 192.168.1.1')
        : api.t('الوصلة اتقطعت — المسار لسه في الجدول', 'link down — the route is still in the table'),
        w / 2, h - 14, { size: 10.5, align: 'center', color: linkUp ? '#5bd97a' : '#ef6472' });

      mRoute.set('10.20.0.0/16');
      mNext.set('192.168.1.1');
      mState.set(linkUp ? api.t('متصلة', 'connected') : api.t('مقطوعة', 'down'));
      mLoss.set(linkUp ? '0' : '100');
      fld.set([
        { k: 'network', v: '10.20.0.0/16' },
        { k: 'next hop', v: '192.168.1.1' },
        { k: 'AD', v: '1 (static)' },
        { k: 'metric', v: '0' },
        { k: api.t('الواجهة', 'interface'), v: 'eth1' }
      ], api.t('جدول التوجيه', 'routing table'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'وصلة الجار', en: 'Neighbour link' }, value: true,
      onLabel: { ar: 'شغّالة', en: 'up' }, offLabel: { ar: 'مقطوعة', en: 'down' },
      onchange: function (v) { linkUp = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المسار الثابت بيعرف الطريق مش حالة الطريق. لو محتاج اكتشاف أعطال تلقائي، ده شغل بروتوكول توجيه مش مسار ثابت.',
      '<b>Takeaway:</b> A static route knows the path, not the path\'s condition. Automatic failure detection is the job of a routing protocol, not a static entry.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ttl-traceroute', num: 32, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h3l2-4 3 8 2-4h6"/></svg>',
  title: { ar: 'الـTTL هو اللي بيرسم خريطة الطريق', en: 'The TTL is what draws the map' },
  subtitle: { ar: 'TTL و traceroute', en: 'TTL and traceroute' },
  card: { ar: 'كل راوتر بينقّص الـTTL واحد. لو وصل صفر، بيرمي الباكيت ويبعت رسالة خطأ. traceroute بيستغل ده: يبعت بـTTL=1، 2، 3… ويجمع العناوين.', en: 'Every router subtracts one from the TTL; at zero it drops the packet and sends an error. Traceroute exploits exactly that: send with TTL 1, 2, 3 and collect the addresses.' },
  fact: {
    ar: 'حقل TTL (8 بت، من 0 لـ255) بيتنقّص عند كل راوتر. لما يوصل صفر، الراوتر بيمسح الباكيت ويبعت ICMP «انتهى الزمن» (النوع 11 كود 0) لعنوان المصدر. traceroute بيبعت حزمة بـTTL=1 → أول راوتر بيرد، بعدها TTL=2 → تاني راوتر، وهكذا. في لينكس بيستخدم UDP بمنافذ عالية، وفي ويندوز ICMP Echo. IPv6 بيسميه Hop Limit وده نفس الفكرة.',
    en: 'The TTL field is eight bits, 0 to 255, and each router decrements it. At zero the router drops the packet and returns ICMP Time Exceeded (type 11, code 0) to the source. Traceroute sends a probe with TTL 1, gets the first router, then TTL 2 for the second, and so on. Linux uses UDP to high ports, Windows uses ICMP echo. IPv6 calls the same field Hop Limit.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد TTL خطوة خطوة وشوف كل قفزة بتظهر بمين وكم استغرقت.',
    en: '<b>Try this:</b> raise the TTL one step at a time and watch each hop appear with its address and time.'
  },
  schematic: true,
  source: { label: 'RFC 791 (TTL), RFC 792 (ICMP type 11), RFC 8200 (Hop Limit)', url: 'https://en.wikipedia.org/wiki/Traceroute' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var ttl = 1;
    var HOPS = [
      { name: 'gw', ip: '192.168.1.1', ms: 1.2 },
      { name: 'isp', ip: '10.10.0.1', ms: 8.4 },
      { name: 'ix', ip: '198.51.100.9', ms: 14.6 },
      { name: 'core', ip: '203.0.113.2', ms: 21.8 },
      { name: 'target', ip: '93.184.216.34', ms: 24.1 }
    ];

    var mHop = api.metric({ label: { ar: 'القفزة', en: 'Hop' } });
    var mIp = api.metric({ label: { ar: 'العنوان', en: 'Address' }, unit: '' });
    var mMs = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 'ms' });
    var mTtl = api.metric({ label: { ar: 'TTL المتبقي', en: 'TTL left' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.34, x0 = 50, x1 = w - 50;
      var step = (x1 - x0) / (HOPS.length - 1);
      HOPS.forEach(function (hp, i) {
        var x = x0 + i * step;
        var reached = i < ttl, current = i === ttl - 1;
        NET.dev(ctx, x, y, i === HOPS.length - 1 ? 'server' : (i === 0 ? 'router' : 'router'), {
          r: 13, color: reached ? (current ? '#f7b23f' : '#37d6c2') : '#4a5a70',
          label: hp.name, sub: reached ? hp.ip : '?'
        });
        if (i < HOPS.length - 1) NET.link(ctx, x + 15, y, x + step - 15, y, { color: 'rgba(120,160,200,.3)' });
        if (reached) NET.text(ctx, hp.ms + ' ms', x, y + 46, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      });
      // الباكيت الحالي
      var cx = x0 + (ttl - 1) * step;
      NET.pkt(ctx, cx, y - 26, 'TTL=' + ttl, { color: '#f7b23f', w: 56, h: 16 });
      NET.text(ctx, ttl <= HOPS.length ? api.t('رد ICMP 11 من القفزة ' + ttl, 'ICMP 11 from hop ' + ttl) : api.t('وصل', 'arrived'),
        w / 2, h - 14, { size: 10.5, align: 'center', color: '#f7b23f' });

      var hp = HOPS[Math.min(ttl, HOPS.length) - 1];
      mHop.set(String(Math.min(ttl, HOPS.length)));
      mIp.set(hp.ip);
      mMs.set(String(hp.ms));
      mTtl.set(String(Math.max(0, 64 - ttl)));
      fld.set(HOPS.slice(0, Math.min(ttl, HOPS.length)).map(function (x, i) {
        return { k: String(i + 1), v: x.ip, note: x.ms + ' ms' };
      }), api.t('المسار', 'the path'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'TTL', en: 'TTL' }, min: 1, max: HOPS.length, step: 1, value: 1,
      oninput: function (v) { ttl = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفيش خريطة للإنترنت، بس فيه أداة بتستغل سلوك TTL عشان ترسمها. نفس الحقل اللي بيمنع الدوران هو اللي بيكشف الطريق.',
      '<b>Takeaway:</b> There is no map of the Internet, just a tool that exploits TTL behaviour to draw one. The same field that prevents loops is the one that reveals the path.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'default-route', num: 33, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 20V6"/><path d="M8 10l4-4 4 4"/><path d="M4 20h16" opacity=".4"/></svg>',
  title: { ar: 'المسار الافتراضي: آخر باب', en: 'The default route: the last door out' },
  subtitle: { ar: '0.0.0.0/0 مقابل مسار محدد', en: '0.0.0.0/0 against a specific route' },
  card: { ar: '0.0.0.0/0 معناه «أي حاجة مش عارفها، خدها من هنا». وهو أطول بادئة ممكنة هي الأقصر — يعني دايمًا آخر اختيار.', en: '0.0.0.0/0 means "anything I do not know about goes here". It is the shortest possible prefix, so it is always the last choice.' },
  fact: {
    ar: 'المسار الافتراضي 0.0.0.0/0 بادئته صفر، فبيطابق كل عنوان. الراوتر بيفضّله آخر واحد لأن قاعدة أطول بادئة بتخلّي أي مسار تاني يفوز عليه. في الشبكة المنزلية، الراوتر عنده مسار افتراضي ناحية مزوّد الخدمة، وأي عنوان مش في الشبكة المحلية بيروح هناك. لو المسار الافتراضي اتشال، الراوتر بيبقى قادر يوصل الشبكات اللي يعرفها بس — والإنترنت كله بيختفي.',
    en: 'A default route of 0.0.0.0/0 has a zero-length prefix, so it matches everything, and longest-prefix match means any other route beats it. On a home network the router holds a default route toward the ISP and everything outside the local subnet goes there. Remove the default route and the router can still reach the networks it knows explicitly, while the rest of the Internet disappears.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل المسار الافتراضي وشوف الوجهات الغريبة بترجع «غير قابلة للوصول» والوجهات المعروفة لسه شغالة.',
    en: '<b>Try this:</b> switch the default route off: unknown destinations become unreachable while the known networks keep working.'
  },
  schematic: true,
  source: { label: 'RFC 1812 §5.2.4.3, RFC 4632', url: 'https://en.wikipedia.org/wiki/Default_route' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var hasDefault = true;

    var mChosen = api.metric({ label: { ar: 'المسار', en: 'Chosen' }, unit: '' });
    var mDst = api.metric({ label: { ar: 'الوجهة', en: 'Destination' }, unit: '' });
    var mResult = api.metric({ label: { ar: 'النتيجة', en: 'Result' }, unit: '' });
    var mPrefix = api.metric({ label: { ar: 'طول البادئة', en: 'Prefix len' } });
    var fld = api.fields();
    var DEST = ['192.168.1.20', '10.20.5.9', '8.8.8.8'];
    var idx = 2;

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var dst = DEST[idx];
      var local = dst.indexOf('192.168.1.') === 0;
      var via = local ? '192.168.1.0/24' : (hasDefault ? '0.0.0.0/0' : '—');
      var ok = local || hasDefault;

      var y = h * 0.42, x0 = 60, xc = w / 2, x1 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مضيف', 'host'), sub: '192.168.1.10' });
      NET.dev(ctx, xc, y, 'router', { r: 16, color: '#9a8cf8', label: 'R1' });
      NET.dev(ctx, x1, y, 'cloud', { r: 18, color: ok ? '#f7b23f' : '#6b809b', label: ok ? api.t('الإنترنت', 'Internet') : api.t('مقطوع', 'no path') });
      NET.link(ctx, x0 + 16, y, xc - 18, y, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, xc + 18, y, x1 - 22, y, { color: ok ? 'rgba(247,178,63,.8)' : 'rgba(239,100,114,.5)', dash: ok ? null : [4, 4] });

      NET.text(ctx, api.t('الوجهة', 'destination') + ': ' + dst, w / 2, 24, { size: 11.5, align: 'center', color: '#e8f0fa', mono: true });
      NET.text(ctx, ok ? api.t('خارج عبر', 'out via') + ' ' + via : api.t('مفيش مسار — الشبكة غير قابلة للوصول', 'no route — network unreachable'),
        w / 2, h - 14, { size: 10.5, align: 'center', color: ok ? '#5bd97a' : '#ef6472' });

      mChosen.set(via);
      mDst.set(dst);
      mResult.set(ok ? api.t('وصل', 'delivered') : api.t('رجع', 'rejected'));
      mPrefix.set(via === '0.0.0.0/0' ? '0' : local ? '24' : '—');
      fld.set([
        { k: '192.168.1.0/24', v: 'connected', note: api.t('محلي', 'local') },
        { k: '10.20.0.0/16', v: 'via 192.168.1.1', note: 'static' },
        { k: '0.0.0.0/0', v: hasDefault ? 'via 192.168.1.254' : api.t('محذوف', 'removed'), note: api.t('افتراضي', 'default') }
      ], api.t('جدول التوجيه', 'routing table'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الوجهة', en: 'Destination' },
      options: [{ value: 0, label: '192.168.1.20' }, { value: 1, label: '10.20.5.9' }, { value: 2, label: '8.8.8.8' }],
      value: 2, onchange: function (v) { idx = Number(v); draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'المسار الافتراضي', en: 'Default route' }, value: true,
      onLabel: { ar: 'موجود', en: 'present' }, offLabel: { ar: 'محذوف', en: 'removed' },
      onchange: function (v) { hasDefault = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المسار الافتراضي مش «مسار لكل حاجة»، هو «مسار للي مش عارفه». عشان كده وجوده بيفرّق بين شبكة متصلة وشبكة معزولة.',
      '<b>Takeaway:</b> A default route is not a route for everything, it is a route for everything unknown. Its presence is the difference between a connected network and an isolated one.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'rip-count-infinity', num: 34, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12a8 8 0 1 1 8 8"/><path d="M4 12l3-2M4 12l3 2"/></svg>',
  title: { ar: 'الخبر الوحش بيلف forever: عدّاد اللانهاية', en: 'Bad news travels in circles: count to infinity' },
  subtitle: { ar: 'RIP وحدّ القفزات', en: 'RIP and the hop limit' },
  card: { ar: 'RIP بيقيس المسافة بعدد القفزات. لما شبكة تقع، الجيران بيعرفوا الخبر متأخر وبيعلّوا العدّاد خطوة خطوة لحد 16 = «مفيش مسار».', en: 'RIP measures distance in hops. When a network dies the neighbours hear late and the metric climbs one step at a time until 16, which means unreachable.' },
  fact: {
    ar: 'RIP (RFC 2453) بيستخدم عدد القفزات كـmetric، والحد الأقصى 15 (و16 = لا يمكن الوصول). المشكلة الكلاسيكية «العدّ للنهاية»: لما R1 يفقد شبكة، R2 لسه عنده مسار ليها (عبر R1) فيعلنها بـ2، فياخدها R1 بـ3، وهكذا لحد 16. الحلول: split horizon (متعلنش مسار لجار أنت نفسك بتاخده منه)، poison reverse (أعلنه بـ16)، وtriggered updates، وأخيرًا تعريف «اللانهاية» برقم صغير (16) عشان الحلقة تخلص بسرعة. RIP بطيء التقارب — بياخد دقايق.',
    en: 'RIP (RFC 2453) uses hop count as its metric with a maximum of 15, and 16 meaning unreachable. The classic count-to-infinity problem: when R1 loses a network, R2 still has a route to it through R1, advertises it as two hops, R1 then takes it as three, and the number climbs to 16. The fixes are split horizon (never advertise a route back to the neighbour you learned it from), poison reverse (advertise it as 16), triggered updates, and defining infinity as a small number so the loop ends quickly. RIP converges slowly, in minutes.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل الشبكة وشوف العدّاد بيطلع قفزة قفزة لحد 16، وبعدين فعّل split horizon وشوف الحلقة بتتقفل.',
    en: '<b>Try this:</b> kill the network and watch the metric climb hop by hop to 16, then enable split horizon and the loop closes.'
  },
  schematic: true,
  source: { label: 'RFC 2453 (RIPv2), RFC 2080 (RIPng)', url: 'https://en.wikipedia.org/wiki/Count-to-infinity_problem' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var split = false, down = false, step = 0;
    var HOPS = [1, 2, 3, 4];

    var mMetric = api.metric({ label: { ar: 'أقصى metric', en: 'Max metric' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mUpdates = api.metric({ label: { ar: 'تحديثات', en: 'Updates' } });
    var mConv = api.metric({ label: { ar: 'التقارب', en: 'Convergence' }, unit: 's' });
    var fld = api.fields();

    function metrics() {
      // بدون split horizon: كل تحديث بيزوّد قفزة لكل راوتر
      var base = down ? 1 + step : 1;
      return HOPS.map(function (_, i) { return Math.min(16, base + i); });
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var m = metrics();
      var y = h * 0.40, x0 = 46, x1 = w - 46;
      var stepX = (x1 - x0) / (HOPS.length - 1);

      HOPS.forEach(function (_, i) {
        var x = x0 + i * stepX;
        NET.dev(ctx, x, y, i === HOPS.length - 1 ? 'host' : 'router', {
          r: 14, color: down && i === HOPS.length - 1 ? '#ef6472' : '#9a8cf8',
          label: i === HOPS.length - 1 ? api.t('الشبكة', 'network') : 'R' + (i + 1),
          sub: m[i] >= 16 ? api.t('مفيش', 'gone') : m[i] + ' ' + api.t('قفزة', 'hops')
        });
        if (i < HOPS.length - 1) NET.link(ctx, x + 16, y, x + stepX - 16, y, { color: 'rgba(120,160,200,.35)' });
      });

      NET.text(ctx, down ? api.t('الشبكة وقعت — العدّاد بيطلع', 'network down — metric climbing')
        : api.t('الشبكة شغالة', 'network up'),
        w / 2, h - 14, { size: 10.5, align: 'center', color: down ? '#ef6472' : '#5bd97a' });
      if (split && down) NET.text(ctx, api.t('split horizon: مفيش إعلان راجع للجار', 'split horizon: no advertisement back to the neighbour'),
        w / 2, h - 32, { size: 9.5, align: 'center', color: '#37d6c2' });

      mMetric.set(String(Math.max.apply(null, m)));
      mState.set(down ? (split ? api.t('اتقفل بسرعة', 'converged fast') : api.t('حلقة', 'looping')) : api.t('مستقرة', 'stable'));
      mUpdates.set(String(step));
      mConv.set(split ? '30' : String(30 + step * 30));
      fld.set(m.map(function (v, i) {
        return { k: 'R' + (i + 1), v: String(v), note: v >= 16 ? api.t('لانهاية', 'infinity') : '' };
      }), api.t('metrics', 'metrics'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'الشبكة', en: 'Network' }, value: true,
      onLabel: { ar: 'شغالة', en: 'up' }, offLabel: { ar: 'وقعت', en: 'down' },
      onchange: function (v) { down = !v; step = 0; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Split horizon', en: 'Split horizon' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { split = v; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'تحديث توجيه', en: 'Routing update' }, onclick: function () { if (down && !split) step = Math.min(15, step + 1); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المشكلة مش في العدّاد، المشكلة في الاعتماد على معلومة جاية من نفس الطريق اللي وقع. split horizon بيمنع الرد على مصدر الخبر.',
      '<b>Takeaway:</b> The counter is not the problem; the problem is trusting information that came from the very path that failed. Split horizon stops answering the source.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ospf-cost', num: 35, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="6" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M7.5 7.5l3 8M16.5 7.5l-3 8M8 6h8" opacity=".7"/></svg>',
  title: { ar: 'OSPF بيختار الأسرع مش الأقصر', en: 'OSPF picks the fastest, not the shortest' },
  subtitle: { ar: 'التكلفة = السعة المرجعية ÷ سرعة الوصلة', en: 'Cost = reference bandwidth / link rate' },
  card: { ar: 'OSPF مش بيعدّ القفزات، بيحسب تكلفة كل وصلة من سرعتها. مسار بقفزتين على خط 1 جيجا أرخص من قفزة واحدة على 10 ميجا.', en: 'OSPF does not count hops; it costs each link from its rate. Two hops of 1 Gbps beat one hop of 10 Mbps.' },
  fact: {
    ar: 'تكلفة OSPF = السعة المرجعية ÷ سرعة الوصلة، والسعة المرجعية الافتراضية 100 ميجابت. يعني: 10 ميجا = 10، 100 ميجا = 1، 1 جيجا = 1 (لأن الناتج أقل من 1 بيتقرّب لـ1)، 10 جيجا = 1 كمان. المشكلة: من 1 جيجا وطالع كل الوصلات بتاخد نفس التكلفة، فالحل إنك ترفع السعة المرجعية (bandwidth-reference 10000) عشان تفرّق بين 1G و10G. OSPF بيحسب أقصر مسار بـDijkstra على مجموع التكاليف.',
    en: 'OSPF cost is reference bandwidth divided by link rate, with the reference defaulting to 100 Mbps: 10 Mbps costs 10, 100 Mbps costs 1, and 1 Gbps also costs 1 because the result is rounded up from below one. The catch is that every link at 1 Gbps or faster looks identical, so operators raise the reference (bandwidth-reference 10000) to separate 1G from 10G. OSPF then runs Dijkstra over the summed costs.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر سرعة الوصلة الطويلة لـ1 جيجا وشوف المسار بيتحوّل — نفس الطوبولوجيا، قرار مختلف.',
    en: '<b>Try this:</b> raise the long link to 1 Gbps and the chosen path flips: same topology, different decision.'
  },
  schematic: true,
  source: { label: 'RFC 2328 §16 (SPF calculation), §A.1 (cost)', url: 'https://en.wikipedia.org/wiki/Open_Shortest_Path_First' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var fastLong = false, ref = 100;

    var mPath = api.metric({ label: { ar: 'المسار', en: 'Path' }, unit: '' });
    var mCost = api.metric({ label: { ar: 'التكلفة', en: 'Cost' } });
    var mHops = api.metric({ label: { ar: 'القفزات', en: 'Hops' } });
    var mRef = api.metric({ label: { ar: 'السعة المرجعية', en: 'Reference' }, unit: 'Mbps' });
    var fld = api.fields();

    function cost(mbps) { return Math.max(1, Math.round(ref / mbps)); }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      // الطوبولوجيا: A—B—C (خط طويل 100M أو 1G) و A—D—C (قفزتين 1G)
      var A = { x: w * 0.10, y: h * 0.5 }, B = { x: w * 0.50, y: h * 0.24 }, C = { x: w * 0.90, y: h * 0.5 }, D = { x: w * 0.50, y: h * 0.76 };
      var longMbps = fastLong ? 1000 : 100;
      var cAB = cost(1000), cBC = cost(1000), cAD = cost(1000), cDC = cost(1000);
      var viaB = cAB + cBC, viaD = cAD + cDC;

      NET.link(ctx, A.x, A.y, B.x, B.y, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.link(ctx, B.x, B.y, C.x, C.y, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.link(ctx, A.x, A.y, D.x, D.y, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.link(ctx, D.x, D.y, C.x, C.y, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.text(ctx, api.t('1 جيجا', '1 Gbps') + ' · ' + cAB, (A.x + B.x) / 2, (A.y + B.y) / 2 - 6, { size: 9, align: 'center', color: '#37d6c2' });
      NET.text(ctx, longMbps >= 1000 ? '1 Gbps' : '100 Mbps', (B.x + C.x) / 2, (B.y + C.y) / 2 - 6, { size: 9, align: 'center', color: '#f7b23f' });
      NET.text(ctx, api.t('1 جيجا', '1 Gbps'), (A.x + D.x) / 2, (A.y + D.y) / 2 + 14, { size: 9, align: 'center', color: '#37d6c2' });
      NET.text(ctx, api.t('1 جيجا', '1 Gbps'), (D.x + C.x) / 2, (D.y + C.y) / 2 + 14, { size: 9, align: 'center', color: '#37d6c2' });

      [['A', A, '#37d6c2'], ['B', B, '#9a8cf8'], ['C', C, '#f7b23f'], ['D', D, '#4aa8e0']].forEach(function (n) {
        NET.dev(ctx, n[1].x, n[1].y, n[0] === 'A' || n[0] === 'C' ? 'host' : 'router', { r: 14, color: n[2], label: n[0] });
      });

      // تظليل المسار الفايز
      var winner = viaB <= viaD ? 'B' : 'D';
      if (winner === 'B') { NET.link(ctx, A.x, A.y, B.x, B.y, { color: '#37d6c2', width: 3 }); NET.link(ctx, B.x, B.y, C.x, C.y, { color: '#37d6c2', width: 3 }); }
      else { NET.link(ctx, A.x, A.y, D.x, D.y, { color: '#37d6c2', width: 3 }); NET.link(ctx, D.x, D.y, C.x, C.y, { color: '#37d6c2', width: 3 }); }

      mPath.set('A → ' + winner + ' → C');
      mCost.set(String(Math.min(viaB, viaD)));
      mHops.set(winner === 'B' ? '2' : '2');
      mRef.set(String(ref));
      fld.set([
        { k: 'A–B', v: String(cAB) }, { k: 'B–C', v: String(cost(longMbps)) },
        { k: 'A–D', v: String(cAD) }, { k: 'D–C', v: String(cDC) },
        { k: api.t('عبر B', 'via B'), v: String(viaB) }, { k: api.t('عبر D', 'via D'), v: String(viaD) }
      ], api.t('تكاليف الوصلات', 'link costs'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'وصلة B–C', en: 'B–C link' },
      options: [{ value: '100', label: '100 Mbps' }, { value: '1000', label: '1 Gbps' }],
      value: '100', onchange: function (v) { fastLong = Number(v) === 1000; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'السعة المرجعية', en: 'Reference bandwidth' },
      options: [{ value: '100', label: '100M' }, { value: '10000', label: '10G' }],
      value: '100', onchange: function (v) { ref = Number(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> «أقصر مسار» في OSPF معناه أرخص تكلفة، مش أقل قفزات. ومع السعة المرجعية الافتراضية، كل الوصلات السريعة بتتساوى — وده خطأ إعداد شائع.',
      '<b>Takeaway:</b> Shortest path in OSPF means cheapest, not fewest hops, and with the default reference bandwidth every fast link ties, which is a common misconfiguration.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'bgp-as-path', num: 36, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="7" r="2"/><circle cx="18" cy="7" r="2"/><circle cx="12" cy="17" r="2"/><path d="M8 7h8M7 9l4 6M17 9l-4 6" opacity=".7"/></svg>',
  title: { ar: 'BGP: الإنترنت بيتكلم سياسة مش مسافات', en: 'BGP: the Internet speaks policy, not distance' },
  subtitle: { ar: 'مسار الأنظمة المستقلة', en: 'The AS path' },
  card: { ar: 'BGP مش بيقيس سرعة ولا قفزات — بيعدّ الأنظمة المستقلة اللي الباكيت هيعدّي عليها، وبيفضّل الأقصر، وبعدها السياسات.', en: 'BGP measures neither speed nor hops: it counts the autonomous systems a packet will cross, prefers the shortest, then applies policy.' },
  fact: {
    ar: 'BGP (RFC 4271) هو بروتوكول التوجيه بين الأنظمة المستقلة (AS). كل AS ليه رقم، والمسار بيتسجّل كسلسلة أرقام (AS_PATH). اختيار المسار: أقصر AS_PATH الأول، وبعدها LOCAL_PREF، وأصل المسار (ORIGIN)، و MED، وآخر حل عنوان الراوتر (router ID). BGP بيثق في الإعلانات، وعشان كده تسريب مسار واحد (route leak) ممكن ياخد ترافيك نص الإنترنت — حصل فعليًا كذا مرة.',
    en: 'BGP (RFC 4271) is the routing protocol between autonomous systems. Each AS has a number, and a route records the sequence of numbers it crossed as AS_PATH. Selection prefers the shortest AS_PATH, then LOCAL_PREF, ORIGIN, MED, and finally router ID as a tiebreak. BGP trusts what it is told, which is why a single route leak can pull a large share of the Internet\'s traffic, as has happened several times.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد AS في مسار وشوف الترافيك بيتحوّل للمسار التاني — BGP مش بيسأل عن السرعة.',
    en: '<b>Try this:</b> lengthen one AS path and traffic shifts to the other route: BGP never asks how fast the link is.'
  },
  schematic: true,
  source: { label: 'RFC 4271 §9.1 (decision process), RFC 1930 (AS numbers)', url: 'https://en.wikipedia.org/wiki/Border_Gateway_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var extraHop = false;

    var mChosen = api.metric({ label: { ar: 'المسار المختار', en: 'Selected' }, unit: '' });
    var mLen = api.metric({ label: { ar: 'طول AS_PATH', en: 'AS_PATH len' } });
    var mReason = api.metric({ label: { ar: 'السبب', en: 'Reason' }, unit: '' });
    var mLocal = api.metric({ label: { ar: 'LOCAL_PREF', en: 'LOCAL_PREF' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var p1 = extraHop ? [64500, 64510, 64520, 3356, 15169] : [64500, 64510, 3356, 15169];
      var p2 = [64500, 64520, 174, 15169];
      var best = p1.length <= p2.length ? 1 : 2;
      var y1 = h * 0.30, y2 = h * 0.64, x0 = 40, x1 = w - 40;

      function path(y, list, col, on, name) {
        var step = (x1 - x0) / (list.length - 1);
        for (var i = 0; i < list.length; i++) {
          var x = x0 + i * step;
          var isEnd = i === 0 || i === list.length - 1;
          NET.dev(ctx, x, y, isEnd ? (i === 0 ? 'host' : 'server') : 'router', {
            r: 12, color: on ? col : 'rgba(147,166,192,.6)',
            label: 'AS' + list[i]
          });
          if (i < list.length - 1) NET.link(ctx, x + 14, y, x + step - 14, y, { color: on ? col + 'cc' : 'rgba(120,160,200,.3)', width: on ? 2.2 : 1.2 });
        }
        NET.text(ctx, name + ' · ' + list.length + ' AS', x0, y - 22, { size: 10, color: on ? col : 'rgba(147,166,192,.8)' });
      }
      path(y1, p1, '#37d6c2', best === 1, api.t('عبر 3356', 'via 3356'));
      path(y2, p2, '#f7b23f', best === 2, api.t('عبر 174', 'via 174'));

      mChosen.set(best === 1 ? '3356' : '174');
      mLen.set(String(best === 1 ? p1.length : p2.length));
      mReason.set(api.t('أقصر AS_PATH', 'shortest AS_PATH'));
      mLocal.set('100');
      fld.set([
        { k: 'AS_PATH 1', v: p1.join(' ') },
        { k: 'AS_PATH 2', v: p2.join(' ') },
        { k: api.t('المختار', 'selected'), v: best === 1 ? '3356' : '174' },
        { k: api.t('السبب', 'reason'), v: api.t('طول المسار', 'path length') }
      ], api.t('قرار BGP', 'BGP decision'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'تسريب مسار في 64510', en: 'Route leak at 64510' }, value: false,
      onLabel: { ar: 'المسار طال', en: 'path grew' }, offLabel: { ar: 'طبيعي', en: 'normal' },
      onchange: function (v) { extraHop = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> BGP بيختار بالسياسة مش بالسرعة. أطول مسار مش بالضرورة أبطأ، وأقصر مسار مش بالضرورة أحسن — ولهذا التسريبات بتوجّه الترافيك في اتجاهات غريبة.',
      '<b>Takeaway:</b> BGP decides by policy, not speed. A longer path is not necessarily slower and the shortest is not necessarily best, which is why leaks send traffic in strange directions.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'admin-distance', num: 37, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18V6M10 18V9M16 18v-5M22 18v-2" opacity=".8"/><path d="M2 18h20" opacity=".4"/></svg>',
  title: { ar: 'نفس الشبكة، ثلاث مصادر: مين يتصدّق؟', en: 'One network, three sources: who is believed?' },
  subtitle: { ar: 'المسافة الإدارية', en: 'Administrative distance' },
  card: { ar: 'لو أكتر من بروتوكول عارف نفس الشبكة، الراوتر بيصدّق الأكثر ثقة: متصل 0، ثابت 1، OSPF 110، RIP 120.', en: 'When several protocols know the same network the router trusts the most believable: connected 0, static 1, OSPF 110, RIP 120.' },
  fact: {
    ar: 'المسافة الإدارية (AD) رقم من 0 لـ255 بيعبّر عن ثقة المصدر: 0 متصل مباشرة، 1 مسار ثابت، 90 EIGRP داخلي، 110 OSPF، 115 IS-IS، 120 RIP، 170 EIGRP خارجي، 255 = غير موثوق (بيتجاهل). الأقل بيفوز. AD بيحلّ التعارض بين بروتوكولات مختلفة، أما الـmetric فبيحلّ داخل نفس البروتوكول. مثال عملي: مسار ثابت لشبكة معينة بيكسب OSPF اللي عارفها — وده أسلوب شائع لعمل override.',
    en: 'Administrative distance runs from 0 to 255 and expresses trust in the source: 0 for connected, 1 for static, 90 for internal EIGRP, 110 for OSPF, 115 for IS-IS, 120 for RIP, 170 for external EIGRP, and 255 meaning untrusted and ignored. The lowest wins. Distance resolves conflicts between different protocols while the metric resolves them inside one, which is why a static route to a specific network beats the OSPF copy and is a common way to override a learned path.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> ضيف مسار ثابت لنفس الشبكة وشوف OSPF بيخسر رغم إن metric بتاعه أحسن.',
    en: '<b>Try this:</b> add a static route for the same network and watch OSPF lose despite a better metric.'
  },
  schematic: true,
  source: { label: 'Cisco administrative distance values; RFC 1812 §5.2.4', url: 'https://en.wikipedia.org/wiki/Administrative_distance' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var staticOn = false;
    var ROWS = [
      { src: { ar: 'متصل', en: 'Connected' }, ad: 0, metric: 0, col: '#37d6c2' },
      { src: { ar: 'ثابت', en: 'Static' }, ad: 1, metric: 0, col: '#4aa8e0' },
      { src: 'OSPF', ad: 110, metric: 20, col: '#9a8cf8' },
      { src: 'RIP', ad: 120, metric: 3, col: '#f7b23f' }
    ];

    var mWin = api.metric({ label: { ar: 'الفايز', en: 'Winner' }, unit: '' });
    var mAd = api.metric({ label: { ar: 'AD', en: 'Distance' } });
    var mMetric = api.metric({ label: { ar: 'metric', en: 'metric' } });
    var mCount = api.metric({ label: { ar: 'مصادر', en: 'Sources' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var list = ROWS.filter(function (r) { return r.ad !== 1 || staticOn; });
      var win = list.slice().sort(function (a, b) { return a.ad - b.ad; })[0];
      var y = 26, rowH = Math.min(34, (h - 50) / list.length);
      list.forEach(function (r, i) {
        var on = r === win;
        ctx.fillStyle = on ? r.col + '2e' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? r.col : 'rgba(120,160,200,.2)'; ctx.lineWidth = on ? 1.9 : 1;
        NET.rr(ctx, 24, y + i * rowH, w - 48, rowH - 6, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, api.pick(r.src), 34, y + i * rowH + rowH / 2, { size: 10.5, color: on ? r.col : 'rgba(200,215,235,.9)' });
        NET.text(ctx, 'AD ' + r.ad + ' · metric ' + r.metric, w - 34, y + i * rowH + rowH / 2,
          { size: 10, align: 'right', color: on ? r.col : 'rgba(147,166,192,.85)', mono: true });
      });
      NET.text(ctx, api.t('الأقل AD بيفوز', 'the lowest distance wins'), w / 2, h - 10, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mWin.set(api.pick(win.src));
      mAd.set(String(win.ad));
      mMetric.set(String(win.metric));
      mCount.set(String(list.length));
      fld.set(list.map(function (r) { return { k: api.pick(r.src), v: 'AD ' + r.ad, note: 'metric ' + r.metric }; }), api.t('المصادر', 'sources'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'مسار ثابت', en: 'Static route' }, value: false,
      onLabel: { ar: 'مضاف', en: 'added' }, offLabel: { ar: 'مش موجود', en: 'absent' },
      onchange: function (v) { staticOn = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> AD مش عن «الأفضل»، هو عن «مين أثق فيه أكتر». عشان كده مسار ثابت واحد بيغلب شبكة كاملة اتعلمها بروتوكول — وساعات بيكسرها.',
      '<b>Takeaway:</b> Administrative distance is not about which path is best, it is about which source is trusted more. That is why one static route beats a whole learned network, and sometimes breaks it.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ecmp', num: 38, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h4l4-6h8M8 12l4 6h8" opacity=".8"/></svg>',
  title: { ar: 'مسارين بنفس التكلفة: الاتنين شغالين', en: 'Two equal paths: use both' },
  subtitle: { ar: 'التوجيه متعدد المسارات المتساوية', en: 'Equal-cost multipath' },
  card: { ar: 'لو مسارين بنفس التكلفة، الراوتر مش بيختار واحد — بيوزّع الحزم بينهم. بس التوزيع بالحزمة بيلخبط TCP.', en: 'When two paths cost the same the router does not pick one, it spreads packets across both. Spreading per packet wrecks TCP, though.' },
  fact: {
    ar: 'ECMP بيسمح بمسارين أو أكتر بنفس التكلفة في نفس الوقت، وبيوزّع بطرق: per-packet (كل حزمة على مسار) أو per-flow (نفس التدفق على نفس المسار). per-packet بيسبب وصول الحزم خارج الترتيب فTCP بيعيد الإرسال ويبطّأ، فالأغلب بيستخدم hashing على 5-tuple عشان كل اتصال يفضل على مسار واحد. الفايدة: استغلال السعة كاملة وعزل جزئي للأعطال. العيب: مسار واحد سريع وواحد بطيء بنفس التكلفة = نص الترافيك بيتبطّأ.',
    en: 'ECMP keeps two or more equal-cost paths active at once and distributes traffic per packet or per flow. Per-packet spreading delivers packets out of order, which makes TCP retransmit and slow down, so most implementations hash the five-tuple to keep each connection on one path. The gain is full use of capacity and partial failure isolation; the cost is that two equal-cost paths of different real speed send half the traffic down the slow one.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين per-packet و per-flow وشوف إعادة الترتيب والفقد.',
    en: '<b>Try this:</b> switch between per-packet and per-flow and watch reordering and loss.'
  },
  schematic: true,
  source: { label: 'RFC 2991 / RFC 2992 (ECMP), RFC 793 (TCP reordering)', url: 'https://en.wikipedia.org/wiki/Equal-cost_multi-path_routing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var mode = 'flow', flows = 2;

    var mPaths = api.metric({ label: { ar: 'مسارات نشطة', en: 'Active paths' } });
    var mSplit = api.metric({ label: { ar: 'توزيع', en: 'Split' }, unit: '' });
    var mReorder = api.metric({ label: { ar: 'إعادة ترتيب', en: 'Reordering' }, unit: '%' });
    var mRate = api.metric({ label: { ar: 'السرعة', en: 'Throughput' }, unit: '%' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var x0 = 50, x1 = w - 50, y = h * 0.5;
      var yA = h * 0.28, yB = h * 0.72;
      NET.dev(ctx, x0, y, 'router', { r: 15, color: '#37d6c2', label: 'R1' });
      NET.dev(ctx, x1, y, 'router', { r: 15, color: '#f7b23f', label: 'R2' });
      NET.link(ctx, x0 + 18, y, w * 0.42, yA, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, w * 0.42, yA, x1 - 18, y, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, x0 + 18, y, w * 0.58, yB, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, w * 0.58, yB, x1 - 18, y, { color: 'rgba(120,160,200,.45)' });
      NET.text(ctx, 'path A · cost 10', w * 0.46, yA - 10, { size: 9.5, align: 'center', color: '#37d6c2' });
      NET.text(ctx, 'path B · cost 10', w * 0.54, yB + 18, { size: 9.5, align: 'center', color: '#f7b23f' });

      // الحزم: per-flow كلها على مسار واحد، per-packet بالتناوب
      var n = 8;
      for (var i = 0; i < n; i++) {
        var onA = mode === 'flow' ? (i % flows === 0) : (i % 2 === 0);
        var t = (i + 1) / (n + 1);
        var px = x0 + (x1 - x0) * t;
        var py = y + (onA ? (yA - y) : (yB - y)) * (t < 0.5 ? t * 2 : (1 - t) * 2);
        NET.pkt(ctx, px, py, '▪', { color: onA ? '#37d6c2' : '#f7b23f', w: 11, h: 11, glow: false });
      }

      NET.text(ctx, mode === 'flow' ? api.t('per-flow: كل اتصال على مسار واحد', 'per-flow: each connection stays on one path')
        : api.t('per-packet: الحزم بتتبدّل بين المسارين', 'per-packet: packets alternate'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: mode === 'flow' ? '#5bd97a' : '#ef6472' });

      mPaths.set('2');
      mSplit.set(mode === 'flow' ? api.t('بالتدفق', 'per flow') : api.t('بالحزمة', 'per packet'));
      mReorder.set(mode === 'flow' ? '0' : '38');
      mRate.set(mode === 'flow' ? '100' : '62');
      fld.set([
        { k: api.t('المسارات', 'paths'), v: '2 × cost 10' },
        { k: api.t('التوزيع', 'distribution'), v: mode },
        { k: api.t('التماثل', 'hashing'), v: mode === 'flow' ? '5-tuple' : api.t('لا', 'none') }
      ], api.t('ECMP', 'ECMP'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة التوزيع', en: 'Distribution' },
      options: [{ value: 'flow', label: { ar: 'بالتدفق', en: 'Per flow' } }, { value: 'packet', label: { ar: 'بالحزمة', en: 'Per packet' } }],
      value: 'flow', onchange: function (v) { mode = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد الاتصالات', en: 'Connections' }, min: 1, max: 4, step: 1, value: flows,
      oninput: function (v) { flows = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ECMP بيستخدم كل السعة، لكن التوزيع لازم يكون بالتدفق مش بالحزمة. إعادة الترتيب أغلى من أي مكسب في السعة.',
      '<b>Takeaway:</b> ECMP uses all the capacity, but the split has to be per flow, not per packet. Reordering costs more than any capacity it buys.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'routing-loop', num: 39, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M7 7h8a3 3 0 0 1 0 6H9a3 3 0 0 0 0 6h8"/><path d="M4 4l3 3-3 3" opacity=".5"/></svg>',
  title: { ar: 'حلقة توجيه: باكيت بيلفّ لحد ما يموت', en: 'A routing loop: a packet circles until it dies' },
  subtitle: { ar: 'TTL هو اللي بينقذ الموقف', en: 'The TTL is the safety net' },
  card: { ar: 'لو راوترين كل واحد بيبعت للتانى، الباكيت بيلفّ. اللي بيوقفه مش ذكاء الشبكة — الـTTL لما يوصل صفر.', en: 'If two routers each point at the other, the packet circles. What stops it is not cleverness in the network: the TTL running out.' },
  fact: {
    ar: 'حلقة التوجيه بتحصل لما جدولين يوجّهوا لبعض: R1 يقول «الشبكة دي عند R2» وR2 يقول «عند R1». الباكيت بيلفّ لحد ما الـTTL يخلص، وبعدها بيتمسح ويتبعت ICMP 11. في مسار بحلقة، الـTTL بيحدد عمر الباكيت: 64 قفزة = 64 لفة سريعة. الأعراض: زمن استجابة عالي جدًا، وTTL صغير جدًا لما الباكيت يوصل، وتحميل عالي على الوصلات بدون ترافيك مفيد.',
    en: 'A routing loop happens when two tables point at each other: R1 says the network is at R2, R2 says it is at R1. The packet circles until the TTL expires, then it is dropped with an ICMP time-exceeded message. On a looped path the TTL sets the packet\'s lifetime: 64 hops means 64 laps. The symptoms are very high latency, a very low TTL on arriving packets, and loaded links carrying no useful traffic.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل الحلقة وشوف الـTTL بينزل لحد ما يموت، وبعدين صلّح المسار.',
    en: '<b>Try this:</b> turn the loop on and watch the TTL fall to zero, then fix the route.'
  },
  schematic: true,
  source: { label: 'RFC 791 (TTL), RFC 1812 §5.2.4.3 (loop prevention)', url: 'https://en.wikipedia.org/wiki/Routing_loop' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var looped = true, ttl = 64, pos = 0, dir = 1;

    var mTtl = api.metric({ label: { ar: 'TTL', en: 'TTL' } });
    var mLaps = api.metric({ label: { ar: 'لفات', en: 'Laps' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mLatency = api.metric({ label: { ar: 'الزمن', en: 'Latency' }, unit: 'ms' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.44, x0 = 60, x1 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مصدر', 'source') });
      NET.dev(ctx, w * 0.36, y, 'router', { r: 15, color: '#9a8cf8', label: 'R1' });
      NET.dev(ctx, w * 0.64, y, 'router', { r: 15, color: '#9a8cf8', label: 'R2' });
      NET.dev(ctx, x1, y, 'server', { r: 13, color: looped ? '#6b809b' : '#5bd97a', label: api.t('هدف', 'target') });
      NET.link(ctx, x0 + 16, y, w * 0.36 - 17, y, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, w * 0.36 + 17, y, w * 0.64 - 17, y, { color: looped ? 'rgba(239,100,114,.9)' : 'rgba(120,160,200,.45)', width: looped ? 2.4 : 1.4 });
      NET.link(ctx, w * 0.64 + 17, y, x1 - 16, y, { color: 'rgba(120,160,200,.45)' });

      var px = looped ? (w * 0.36 + 17) + (w * 0.28 - 34) * pos : w * 0.64 + 30;
      NET.pkt(ctx, px, y - 24, 'TTL ' + ttl, { color: looped ? '#ef6472' : '#5bd97a', w: 56, h: 16 });

      if (looped) {
        NET.text(ctx, api.t('R1 → R2 → R1 → …', 'R1 to R2 to R1…'), w / 2, y + 52, { size: 10, align: 'center', color: '#ef6472' });
      }
      NET.text(ctx, looped ? (ttl > 0 ? api.t('الباكيت بيلفّ', 'the packet is circling') : api.t('الـTTL خلص — الباكيت اتمسح', 'TTL exhausted — packet dropped'))
        : api.t('المسار سليم', 'path is clean'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: looped && ttl === 0 ? '#ef6472' : (looped ? '#f7b23f' : '#5bd97a') });

      mTtl.set(String(ttl));
      mLaps.set(String(64 - ttl));
      mState.set(looped ? (ttl ? api.t('حلقة', 'looping') : api.t('ميّت', 'dropped')) : api.t('سليم', 'clean'));
      mLatency.set(String(looped ? (64 - ttl) * 2 : 4));
      fld.set([
        { k: 'R1', v: looped ? api.t('الهدف عند R2', 'target via R2') : api.t('الهدف مباشر', 'target direct') },
        { k: 'R2', v: looped ? api.t('الهدف عند R1', 'target via R1') : api.t('الهدف مباشر', 'target direct') },
        { k: 'TTL', v: String(ttl) },
        { k: 'ICMP', v: ttl === 0 && looped ? 'type 11' : '—' }
      ], api.t('الجداول', 'tables'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'حلقة التوجيه', en: 'Routing loop' }, value: true,
      onLabel: { ar: 'مفعّلة', en: 'on' }, offLabel: { ar: 'مصلّحة', en: 'fixed' },
      onchange: function (v) { looped = v; ttl = 64; pos = 0; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'خطوة', en: 'One hop' }, ghost: true,
      onclick: function () { if (looped && ttl > 0) { ttl--; pos = 1 - pos; draw(); } }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الـTTL مش تحسين، هو شبكة أمان: أي حلقة في التوجيه بتتحول من كارثة دائمة لباكيت بيموت بعد عدد قفزات. عشان كده أول حاجة تتشيك في حلقة هي قيمة TTL.',
      '<b>Takeaway:</b> The TTL is not an optimisation, it is a safety net that turns any routing loop from a permanent disaster into a packet that dies after a bounded number of hops. That is why the TTL is the first thing to check when you suspect a loop.'));
    st.setDraw(draw);
    api.anim(function (dt) {
      if (!looped || ttl === 0) return;
      if ((window.__lp = (window.__lp || 0) + dt) > 0.4) { window.__lp = 0; ttl--; pos = 1 - pos; draw(); }
    });
  }
});
LAB.define({
  id: 'convergence', num: 40, category: 'routing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8" stroke-dasharray="3 3"/><path d="M12 8v4l3 2"/></svg>',
  title: { ar: 'بين ما تقع الوصلة وما يعرف الجميع', en: 'Between the link dying and everyone knowing' },
  subtitle: { ar: 'زمن التقارب', en: 'Convergence time' },
  card: { ar: 'الوصلة بتقع في لحظة، والشبكة بتعرف بعد ثواني أو دقايق. في الفترة دي الترافيك بيروح في مسار ميت.', en: 'A link dies in an instant; the network learns seconds or minutes later. In between, traffic goes down a dead path.' },
  fact: {
    ar: 'التقارب هو الزمن من تغيّر الطوبولوجيا لحد ما كل الراوترات تتفق على الجداول الجديدة. العوامل: مدة كشف العطل (hello/dead timers)، ومدة نشر التحديث، ووقت الحساب. مثال: OSPF افتراضيًا hello كل 10 ثواني وdead 40 ثانية على الشبكات البثّية — يعني الراوتر ممكن يقعد 40 ثانية قبل ما يحس. EIGRP أسرع (hello 5، hold 15). BGP بطيء بطبيعته (دقايق) لأنه بيعتمد على TCP وعلى سياسات. الحل العملي: BFD للكشف السريع (مللي ثانية) بغض النظر عن البروتوكول.',
    en: 'Convergence is the time from a topology change until every router agrees on the new tables. It is built from failure detection (hello and dead timers), update propagation and computation. OSPF defaults to a 10-second hello and a 40-second dead interval on broadcast networks, so a router may not notice for 40 seconds; EIGRP is faster with a 5-second hello and 15-second hold; BGP is slow by nature, in minutes, because it rides TCP and policy. The practical fix is BFD, which detects failure in milliseconds regardless of the routing protocol.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل الوصلة وشوف العدّاد: في الفترة دي الباكيتات بتضيع، وبعد التقارب بترجع.',
    en: '<b>Try this:</b> cut the link and watch the counter: packets drop during the gap and resume once the network converges.'
  },
  schematic: true,
  source: { label: 'RFC 2328 §9 (hello/dead intervals), RFC 5880 (BFD)', url: 'https://en.wikipedia.org/wiki/Convergence_(routing)' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var down = false, t = 0, protocol = 'ospf';

    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Elapsed' }, unit: 's' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mDrop = api.metric({ label: { ar: 'حزم ضاعت', en: 'Dropped' } });
    var mTimer = api.metric({ label: { ar: 'المؤقّت', en: 'Dead timer' }, unit: 's' });
    var fld = api.fields();
    var dead = { ospf: 40, eigrp: 15, bfd: 0.3 };

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var conv = down ? dead[protocol] : 0;
      var converged = !down || t >= conv;
      var y = h * 0.34;
      NET.dev(ctx, 60, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مصدر', 'source') });
      NET.dev(ctx, w * 0.35, y, 'router', { r: 14, color: '#9a8cf8', label: 'R1' });
      NET.dev(ctx, w * 0.65, y, 'router', { r: 14, color: '#9a8cf8', label: 'R2' });
      NET.dev(ctx, w - 60, y, 'server', { r: 13, color: converged ? '#5bd97a' : '#6b809b', label: api.t('هدف', 'target') });
      NET.link(ctx, 76, y, w * 0.35 - 16, y, { color: 'rgba(120,160,200,.45)' });
      NET.link(ctx, w * 0.35 + 16, y, w * 0.65 - 16, y, { color: down ? 'rgba(239,100,114,.6)' : 'rgba(120,160,200,.45)', dash: down ? [4, 4] : null });
      NET.link(ctx, w * 0.65 + 16, y, w - 76, y, { color: converged ? 'rgba(120,160,200,.45)' : 'rgba(120,160,200,.2)' });
      // مسار بديل: قوس تحت بين الراوترين (مش خط مقطوع في الهوا)
      ctx.save();
      ctx.strokeStyle = converged ? 'rgba(55,214,194,.85)' : 'rgba(120,160,200,.22)';
      ctx.lineWidth = converged ? 2 : 1.2;
      ctx.beginPath();
      ctx.moveTo(w * 0.35 + 12, y + 12);
      ctx.quadraticCurveTo(w / 2, y + 82, w * 0.65 - 12, y + 12);
      ctx.stroke();
      ctx.restore();
      NET.text(ctx, api.t('المسار البديل', 'backup path'), w / 2, y + 74, { size: 9, align: 'center', color: converged ? '#37d6c2' : 'rgba(147,166,192,.6)' });

      NET.text(ctx, down ? (converged ? api.t('اتقارب — الترافيك رجع', 'converged — traffic is back') : api.t('لسه بيعيد الحساب…', 'still recomputing…'))
        : api.t('مستقر', 'stable'), w / 2, h - 12, { size: 10.5, align: 'center', color: converged ? '#5bd97a' : '#f7b23f' });

      mTime.set(t.toFixed(1));
      mState.set(down ? (converged ? api.t('متقارب', 'converged') : api.t('مكسور', 'broken')) : api.t('مستقر', 'stable'));
      mDrop.set(String(down && !converged ? Math.round(t * 1000) : 0));
      mTimer.set(String(dead[protocol]));
      fld.set([
        { k: api.t('البروتوكول', 'protocol'), v: protocol.toUpperCase() },
        { k: api.t('مؤقّت الموت', 'dead timer'), v: dead[protocol] + ' s' },
        { k: api.t('المنقضي', 'elapsed'), v: t.toFixed(1) + ' s' },
        { k: api.t('الحالة', 'state'), v: down ? (converged ? 'converged' : 'blackhole') : 'stable' }
      ], api.t('التقارب', 'convergence'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'الوصلة الأساسية', en: 'Primary link' }, value: true,
      onLabel: { ar: 'شغالة', en: 'up' }, offLabel: { ar: 'وقعت', en: 'down' },
      onchange: function (v) { down = !v; t = 0; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'البروتوكول', en: 'Protocol' },
      options: [{ value: 'ospf', label: 'OSPF' }, { value: 'eigrp', label: 'EIGRP' }, { value: 'bfd', label: 'BFD' }],
      value: 'ospf', onchange: function (v) { protocol = v; t = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> العطل بيحصل في مللي ثانية، والاتفاق بياخد ثواني. كل ثانية في النص هي ترافيك ضايع — عشان كده مؤقتات الكشف بتتظبط وBFD بيتضاف.',
      '<b>Takeaway:</b> The failure happens in milliseconds and agreement takes seconds. Every second in between is lost traffic, which is why detection timers get tuned and BFD gets added.'));
    st.setDraw(draw);
    api.anim(function (dt) { if (down && t < 60) { t += dt; if (Math.floor(t * 10) % 3 === 0) draw(); } });
  }
});
LAB.define({
  id: 'tcp-header', num: 41, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M3 11h18M3 15h18" opacity=".4"/><path d="M7 6v5M12 11v7M17 6v5" opacity=".6"/></svg>',
  title: { ar: 'هيدر TCP: عشرين بايت فيها كل القصة', en: 'The TCP header: twenty bytes that tell the whole story' },
  subtitle: { ar: 'منافذ، تسلسل، أعلام، نافذة', en: 'Ports, sequence, flags, window' },
  card: { ar: 'المنافذ بتقول مين بيتكلم، وأرقام التسلسل بترتب البيانات، والأعلام بتقول إيه نوع الرسالة، والنافذة بتقول استحملني كام بايت.', en: 'Ports say who is talking, sequence numbers order the bytes, flags say what kind of message it is, and the window says how much more can be accepted.' },
  fact: {
    ar: 'هيدر TCP 20 بايت على الأقل: منفذ المصدر والوجهة (16 بت لكل واحد، حتى 65,535)، رقم التسلسل (32 بت) ورقم التأكيد، طول الهيدر، و6 أعلام أساسية (URG, ACK, PSH, RST, SYN, FIN) + CWR/ECE، ونافذة الاستقبال (16 بت = 65,535 بايت، وتتضاعف مع window scaling)، والفحص، ومؤشر الحالات العاجلة. الأرقام دي بتتحسب بالبايت مش بالحزمة — كل بايت في التدفق له رقم.',
    en: 'The TCP header is at least 20 bytes: source and destination ports of 16 bits each up to 65,535, a 32-bit sequence number and acknowledgement number, header length, six base flags (URG, ACK, PSH, RST, SYN, FIN) plus CWR and ECE, a 16-bit receive window of up to 65,535 bytes that window scaling multiplies, a checksum and an urgent pointer. The numbering counts bytes, not packets: every byte in the stream has a number.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الأعلام وشوف معنى الرسالة بيتغيّر (SYN = فتح، RST = ارفض، FIN = إغلاق).',
    en: '<b>Try this:</b> change the flags and the meaning changes: SYN opens, RST refuses, FIN closes.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.1 (TCP header format), RFC 7323 (window scaling)', url: 'https://en.wikipedia.org/wiki/Transmission_Control_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var flags = { SYN: 1, ACK: 0, FIN: 0, RST: 0, PSH: 0, URG: 0 };
    var win = 64240, seq = 1043;

    var mFlags = api.metric({ label: { ar: 'الأعلام', en: 'Flags' }, unit: '' });
    var mWin = api.metric({ label: { ar: 'النافذة', en: 'Window' }, unit: 'B' });
    var mHdr = api.metric({ label: { ar: 'الهيدر', en: 'Header' }, unit: 'B' });
    var mSeq = api.metric({ label: { ar: 'التسلسل', en: 'Seq' } });
    var fld = api.fields();

    function flagStr() {
      return ['URG', 'ACK', 'PSH', 'RST', 'SYN', 'FIN'].filter(function (f) { return flags[f]; }).join(',') || api.t('بدون', 'none');
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var rows = [
        [{ n: api.t('منفذ المصدر', 'src port') + ' 49152', b: 16, c: '#37d6c2' }, { n: api.t('منفذ الوجهة', 'dst port') + ' 443', b: 16, c: '#4aa8e0' }],
        [{ n: 'seq ' + seq, b: 32, c: '#9a8cf8' }],
        [{ n: 'ack ' + (seq + 1), b: 32, c: '#9a8cf8' }],
        [{ n: 'hdr 20B', b: 8, c: '#6b809b' }, { n: flagStr(), b: 24, c: '#f7b23f' }],
        [{ n: 'window ' + win, b: 16, c: '#5bd97a' }, { n: 'checksum', b: 16, c: '#e879a6' }],
        [{ n: 'urgent ptr', b: 16, c: '#6b809b' }, { n: api.t('خيارات', 'options'), b: 16, c: 'rgba(147,166,192,.7)' }]
      ];
      var y = 28, rh = 32;
      rows.forEach(function (r, i) {
        NET.strip(ctx, 22, y + i * (rh + 7), w - 44, rh, r, { span: 32, bytes: false, size: 9.5, min: 16, gap: 2 });
      });
      NET.text(ctx, api.t('٢٠ بايت · كل بايت في التدفق له رقم تسلسل', '20 bytes · every byte in the stream has a sequence number'),
        22, h - 12, { size: 9.5, color: 'rgba(147,166,192,.85)' });

      mFlags.set(flagStr());
      mWin.set(String(win));
      mHdr.set('20');
      mSeq.set(String(seq));
      fld.set([
        { k: 'src port', v: '49152' }, { k: 'dst port', v: '443' },
        { k: 'seq', v: String(seq) }, { k: 'ack', v: String(seq + 1) },
        { k: 'flags', v: flagStr() },
        { k: 'window', v: win + ' B' }
      ], api.t('حقول TCP', 'TCP fields'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الأعلام', en: 'Flags' },
      options: [
        { value: 'SYN', label: 'SYN' }, { value: 'ACK', label: 'ACK' },
        { value: 'PSH', label: 'PSH' }, { value: 'FIN', label: 'FIN' }, { value: 'RST', label: 'RST' }
      ],
      value: 'SYN',
      onchange: function (v) { flags = { SYN: 0, ACK: 0, FIN: 0, RST: 0, PSH: 0, URG: 0 }; flags[v] = 1; if (v === 'PSH') flags.ACK = 1; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نافذة الاستقبال', en: 'Receive window' }, min: 1024, max: 65535, step: 1024, value: win,
      format: function (v) { return v + ' B'; }, oninput: function (v) { win = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'رقم التسلسل', en: 'Sequence' }, min: 0, max: 5000, step: 1, value: seq,
      oninput: function (v) { seq = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TCP مش بيبعت «رسائل»، هو بيبعت بايتات مرقّمة. كل حقل في الهيدر موجود عشان جهة الاستقبال تعرف ترتّب، تأكّد، وتوقف الإرسال لو مش قادرة.',
      '<b>Takeaway:</b> TCP does not send messages, it sends numbered bytes. Every header field exists so the receiver can order, acknowledge, and stop the sender when it cannot keep up.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'handshake', num: 42, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h10l-3-3M20 16H10l3 3"/></svg>',
  title: { ar: 'المصافحة الثلاثية: قبل أي بيانات', en: 'The three-way handshake: before any data' },
  subtitle: { ar: 'SYN و SYN-ACK و ACK', en: 'SYN, SYN-ACK, ACK' },
  card: { ar: 'قبل ما يتبعت أي بايت بيانات، الاتنين بيتفقوا على أرقام البداية والخيارات: طلب، رد بموافقة، تأكيد. تلات رسائل ورحلة كاملة.', en: 'Before a single byte of data, both sides agree on starting numbers and options: a request, an agreeing reply, an acknowledgement. Three messages and one round trip.' },
  fact: {
    ar: 'المصافحة: (1) العميل بيبعت SYN وفيه رقم تسلسل عشوائي (ISN) وخيارات زي MSS وwindow scale وSACK. (2) السيرفر بيرد SYN-ACK برقمه العشوائي وتأكيد لرقم العميل +1. (3) العميل بيرد ACK. بعد كده الاتصال «مُقام». ليه أرقام عشوائية؟ عشان تمنع حزم قديمة من اتصال سابق إنها تتقبل، وتصعّب تخمين الأرقام. التكلفة: رحلة كاملة قبل أول بايت بيانات — ولهذا TLS 1.3 وQUIC بيقلّلوها.',
    en: 'The handshake: the client sends SYN with a random initial sequence number and options such as MSS, window scale and SACK; the server answers SYN-ACK with its own random number and an acknowledgement of the client number plus one; the client sends ACK, and the connection is established. The random numbers stop stale segments from an earlier connection being accepted and make sequence guessing harder. The cost is a full round trip before the first data byte, which is what TLS 1.3 and QUIC reduce.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل المصافحة خطوة خطوة وشوف الأرقام والأعلام في كل رسالة.',
    en: '<b>Try this:</b> step through the handshake and read the numbers and flags in each message.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.5 (connection establishment), RFC 6528 (ISN generation)', url: 'https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Connection_establishment' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var step = 0; // 0 لا شيء، 1 SYN، 2 SYN-ACK، 3 ACK، 4 بيانات
    var cIsn = 1043, sIsn = 88211;

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mRtt = api.metric({ label: { ar: 'رحلات', en: 'Round trips' } });
    var mMsgs = api.metric({ label: { ar: 'رسائل', en: 'Messages' } });
    var mNext = api.metric({ label: { ar: 'التالي', en: 'Next' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var xc = w * 0.22, xs = w * 0.78, y0 = 34, y1 = h - 34;
      NET.dev(ctx, xc, y0, 'host', { r: 13, color: '#37d6c2', label: api.t('عميل', 'client') });
      NET.dev(ctx, xs, y0, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      ctx.strokeStyle = 'rgba(120,160,200,.35)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xc, y0 + 20); ctx.lineTo(xc, y1); ctx.moveTo(xs, y0 + 20); ctx.lineTo(xs, y1); ctx.stroke();

      var msgs = [
        { dir: 1, label: 'SYN seq=' + cIsn, y: 0.16, col: '#37d6c2' },
        { dir: -1, label: 'SYN-ACK seq=' + sIsn + ' ack=' + (cIsn + 1), y: 0.38, col: '#f7b23f' },
        { dir: 1, label: 'ACK ack=' + (sIsn + 1), y: 0.60, col: '#37d6c2' },
        { dir: 1, label: api.t('بيانات', 'data') + ' seq=' + (cIsn + 1), y: 0.82, col: '#5bd97a' }
      ];
      msgs.forEach(function (m, i) {
        var on = i < step;
        if (!on) return;
        var y = y0 + 20 + (y1 - y0 - 20) * m.y;
        var x1 = m.dir > 0 ? xs : xc, x2 = m.dir > 0 ? xc : xs;
        NET.arrow(ctx, x1 + (m.dir > 0 ? -6 : 6), y, x2 + (m.dir > 0 ? 6 : -6), y, { color: m.col, width: 2 });
        NET.text(ctx, m.label, (xc + xs) / 2, y - 8, { size: 9.5, align: 'center', color: m.col, mono: true });
      });

      var states = [api.t('مغلق', 'closed'), 'SYN_SENT', 'SYN_RCVD', 'ESTABLISHED', api.t('بيانات', 'data flow')];
      NET.text(ctx, states[Math.min(step, 4)], w / 2, h - 10, { size: 11, align: 'center', color: '#e8f0fa' });

      mState.set(states[Math.min(step, 4)]);
      mRtt.set(String(step === 0 ? 0 : step === 1 ? 0.5 : 1));
      mMsgs.set(String(step));
      mNext.set(step < 3 ? ['SYN', 'SYN-ACK', 'ACK', '—'][step] : '—');
      fld.set([
        { k: 'client ISN', v: String(cIsn) },
        { k: 'server ISN', v: String(sIsn) },
        { k: 'next client seq', v: String(cIsn + 1) },
        { k: 'next server seq', v: String(sIsn + 1) },
        { k: api.t('الحالة', 'state'), v: states[Math.min(step, 4)] }
      ], api.t('أرقام المصافحة', 'handshake numbers'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة التالية', en: 'Next step' },
      onclick: function () { step = Math.min(4, step + 1); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true,
      onclick: function () { step = 0; cIsn = 1000 + Math.floor(Math.random() * 4000); sIsn = 80000 + Math.floor(Math.random() * 9000); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المصافحة بتتفق على نقطة البداية في الاتجاهين. مفيش بيانات قبلها، والتكلفة رحلة كاملة — ولهذا السرعة في الويب متعلقة بالمسافة.',
      '<b>Takeaway:</b> The handshake agrees a starting point in both directions. No data flows before it, and it costs a full round trip, which is why web speed is tied to distance.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'tcp-close', num: 43, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 12h6M13 12h6"/><path d="M8 9l3 3-3 3M16 9l-3 3 3 3" opacity=".7"/></svg>',
  title: { ar: 'الإغلاق أربع رسائل، وبعدها استنى', en: 'Closing takes four messages, then a wait' },
  subtitle: { ar: 'FIN و TIME_WAIT', en: 'FIN and TIME_WAIT' },
  card: { ar: 'كل طرف بيقفل جهته لوحده، فالإغلاق أربع خطوات. وبعدها اللي بدأ الإغلاق بيستنى ضعف عمر الحزمة قبل ما يقفل نهائيًا.', en: 'Each side closes its own direction, so closing takes four steps. Then the side that closed first waits twice the segment lifetime before letting go.' },
  fact: {
    ar: 'الإغلاق: (1) A يبعت FIN، (2) B يرد ACK، (3) B يبعت FIN بتاعه، (4) A يرد ACK. اللي بيبدأ الإغلاق بيدخل TIME_WAIT لمدة 2×MSL (عادة 60 ثانية) عشان: يتأكد إن الـACK الأخير وصل، وأي حزمة قديمة من الاتصال ده تموت قبل ما نفس المنفذين يتستخدموا تاني. ده سبب إن السيرفرات بتشوف منافذ كتير في TIME_WAIT بعد حمل عالي، وإن إعادة استخدام المنفذ بسرعة بتحتاج SO_REUSEADDR.',
    en: 'Closing runs: A sends FIN, B acknowledges, B sends its own FIN, A acknowledges. The side that initiated the close then sits in TIME_WAIT for twice the maximum segment lifetime, usually 60 seconds, for two reasons: to be sure the final ACK arrived, and to let any stale segments from that connection die before the same port pair is reused. That is why busy servers show many ports in TIME_WAIT, and why fast port reuse needs SO_REUSEADDR.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل خطوة خطوة وشوف TIME_WAIT بيبدأ امتى وبيخلص بعد كام ثانية.',
    en: '<b>Try this:</b> step through the close and watch when TIME_WAIT starts and how long it lasts.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.5 (connection termination), §3.5.2.13 (TIME-WAIT)', url: 'https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Connection_termination' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var step = 0;

    var mState = api.metric({ label: { ar: 'حالة A', en: 'A state' }, unit: '' });
    var mB = api.metric({ label: { ar: 'حالة B', en: 'B state' }, unit: '' });
    var mWait = api.metric({ label: { ar: 'TIME_WAIT', en: 'TIME_WAIT' }, unit: 's' });
    var mMsgs = api.metric({ label: { ar: 'رسائل', en: 'Messages' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var xa = w * 0.22, xb = w * 0.78, y0 = 34, y1 = h - 34;
      NET.dev(ctx, xa, y0, 'host', { r: 13, color: '#37d6c2', label: 'A' });
      NET.dev(ctx, xb, y0, 'server', { r: 13, color: '#f7b23f', label: 'B' });
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xa, y0 + 20); ctx.lineTo(xa, y1); ctx.moveTo(xb, y0 + 20); ctx.lineTo(xb, y1); ctx.stroke();

      var msgs = [
        { from: 'A', label: 'FIN', col: '#37d6c2' },
        { from: 'B', label: 'ACK', col: '#f7b23f' },
        { from: 'B', label: 'FIN', col: '#f7b23f' },
        { from: 'A', label: 'ACK', col: '#37d6c2' }
      ];
      msgs.forEach(function (m, i) {
        if (i >= step) return;
        var y = y0 + 30 + i * ((y1 - y0 - 40) / 4);
        var x1 = m.from === 'A' ? xa : xb, x2 = m.from === 'A' ? xb : xa;
        NET.arrow(ctx, x1 + (m.from === 'A' ? 6 : -6), y, x2 + (m.from === 'A' ? -6 : 6), y, { color: m.col, width: 2 });
        NET.text(ctx, m.label, (xa + xb) / 2, y - 7, { size: 10, align: 'center', color: m.col, mono: true });
      });

      var statesA = [api.t('مفتوح', 'ESTABLISHED'), 'FIN_WAIT_1', 'FIN_WAIT_2', 'TIME_WAIT', api.t('مغلق', 'CLOSED')];
      var statesB = [api.t('مفتوح', 'ESTABLISHED'), 'CLOSE_WAIT', 'LAST_ACK', api.t('مغلق', 'CLOSED'), api.t('مغلق', 'CLOSED')];
      var sA = statesA[Math.min(step, 4)], sB = statesB[Math.min(step, 4)];
      NET.text(ctx, 'A: ' + sA + '   ·   B: ' + sB, w / 2, h - 10, { size: 10.5, align: 'center', color: '#e8f0fa' });

      mState.set(sA);
      mB.set(sB);
      mWait.set(String(step >= 4 ? 60 : 0));
      mMsgs.set(String(step));
      fld.set([
        { k: 'A', v: sA }, { k: 'B', v: sB },
        { k: 'MSL', v: '30 s' },
        { k: 'TIME_WAIT', v: step >= 4 ? '60 s (2 × MSL)' : '—' }
      ], api.t('الحالات', 'states'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة التالية', en: 'Next step' },
      onclick: function () { step = Math.min(4, step + 1); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { step = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الإغلاق أغلى من الفتح (4 رسائل بدل 3) وبيخلي منفذ مشغول دقيقة. عشان كده الاتصالات القصيرة كتير بتستهلك منافذ وبتحتاج إدارة.',
      '<b>Takeaway:</b> Closing costs more than opening, four messages instead of three, and it holds a port for a minute. That is why many short connections exhaust ports and need management.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'sliding-window', num: 44, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="8" width="8" height="8" rx="1"/><path d="M14 8h6M14 12h6M14 16h6" opacity=".5"/></svg>',
  title: { ar: 'النافذة بتزحف مع كل تأكيد', en: 'The window slides with every acknowledgement' },
  subtitle: { ar: 'النافذة المنزلقة', en: 'The sliding window' },
  card: { ar: 'المُرسل مش بيستنى تأكيد لكل حزمة — بيبعت نافذة كاملة، وكل ACK بيزحف النافذة للأمام. النافذة هي اللي بتحدد السرعة على المسافات الطويلة.', en: 'A sender does not wait for an acknowledgement per packet: it sends a whole window and each ACK slides that window forward. The window is what sets speed on long paths.' },
  fact: {
    ar: 'النافذة المنزلقة بتسمح بإرسال عدة مقاطع قبل التأكيد. النافذة بتتقاس بالبايت: لو 64 كيلوبايت، المُرسل يقدر يبعت 64 كيلوبايت قبل ما يستنى ACK. كل ACK بيأكّد بايتات معينة، والنافذة بتزحف. حجم البيانات اللي ممكن تكون في الهوا = أقل من نافذة المُرسل ونافذة المستقبل. ولهذا النافذة الصغيرة = سرعة قليلة، مهما كانت سعة الخط.',
    en: 'A sliding window allows several segments in flight before an acknowledgement. The window counts bytes: with 64 KB the sender may have 64 KB outstanding, and each ACK acknowledges some prefix of the stream and slides the window. What can be in flight is the smaller of the sender window and the receiver window, which is why a small window caps speed no matter how much bandwidth the link has.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> صغّر النافذة لـ4 مقاطع وشوف الإرسال بيتوقف مستنيًا التأكيدات.',
    en: '<b>Try this:</b> shrink the window to four segments and watch the sender stall waiting for acknowledgements.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.4 (sliding window), RFC 7323', url: 'https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Flow_control' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var winSeg = 6, acked = 0, total = 24;

    var mInFlight = api.metric({ label: { ar: 'في الهوا', en: 'In flight' } });
    var mSent = api.metric({ label: { ar: 'مُرسل', en: 'Sent' } });
    var mWin = api.metric({ label: { ar: 'النافذة', en: 'Window' }, unit: 'seg' });
    var mStall = api.metric({ label: { ar: 'توقف', en: 'Stalls' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var segW = Math.min(38, (w - 60) / total), y = h * 0.34;
      for (var i = 0; i < total; i++) {
        var x = 30 + i * segW;
        var state = i < acked ? 'acked' : (i < acked + winSeg ? 'flight' : 'queued');
        var col = state === 'acked' ? 'rgba(91,217,122,.55)' : state === 'flight' ? '#37d6c2' : 'rgba(120,160,200,.28)';
        ctx.fillStyle = state === 'acked' ? 'rgba(91,217,122,.18)' : state === 'flight' ? 'rgba(55,214,194,.25)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = col; ctx.lineWidth = state === 'flight' ? 1.8 : 1;
        NET.rr(ctx, x + 1, y, Math.max(6, segW - 3), 26, 3); ctx.fill(); ctx.stroke();
        if (segW > 22) NET.text(ctx, String(i + 1), x + segW / 2, y + 17, { size: 8, align: 'center', color: col, mono: true });
      }
      // مؤشر النافذة
      var wx = 30 + acked * segW, ww = winSeg * segW;
      ctx.strokeStyle = '#f7b23f'; ctx.lineWidth = 1.6;
      ctx.strokeRect(wx, y - 8, ww, 42);
      NET.text(ctx, api.t('النافذة', 'window'), wx + ww / 2, y - 14, { size: 9, align: 'center', color: '#f7b23f' });

      NET.text(ctx, api.t('أخضر: اتأكّد · سماوي: في الهوا · رمادي: مستني', 'green: acked · cyan: in flight · grey: queued'),
        w / 2, h - 12, { size: 9.5, align: 'center', color: 'rgba(147,166,192,.9)' });

      mInFlight.set(String(Math.min(winSeg, total - acked)));
      mSent.set(String(acked));
      mWin.set(String(winSeg));
      mStall.set(String(Math.floor(total / Math.max(1, winSeg))));
      fld.set([
        { k: api.t('النافذة', 'window'), v: winSeg + ' ' + api.t('مقاطع', 'segments') },
        { k: api.t('في الهوا', 'in flight'), v: String(Math.min(winSeg, total - acked)) },
        { k: api.t('اتأكّد', 'acked'), v: String(acked) + ' / ' + total }
      ], api.t('حالة الإرسال', 'send state'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'حجم النافذة', en: 'Window size' }, min: 1, max: 12, step: 1, value: winSeg,
      format: function (v) { return v + ' seg'; }, oninput: function (v) { winSeg = v; acked = Math.min(acked, total - 1); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'وصول ACK', en: 'ACK arrives' },
      onclick: function () { acked = Math.min(total, acked + Math.max(1, Math.floor(winSeg / 2))); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { acked = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> النافذة هي «كام بايت مسموح في الهوا». كل ما تكبر، كل ما الخط يتستغل أكتر — بشرط إن المستقبل يقدر يستحمل.',
      '<b>Takeaway:</b> The window is how many bytes may be in flight. The larger it is the more of the link you can use, as long as the receiver can keep up.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'rto', num: 45, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 8v4l2.5 2"/></svg>',
  title: { ar: 'يعيد إمتى؟ المؤقّت بيتعلّم من القياس', en: 'When to resend? The timer learns from measurements' },
  subtitle: { ar: 'تقدير زمن الإعادة RTO', en: 'Estimating the retransmission timeout' },
  card: { ar: 'TCP بيقيس زمن كل رحلة ويحسب متوسط متحرك + هامش تقلّب. لو التأكيد اتأخر عن المتوسط + 4 أضعاف التقلّب، يعيد الإرسال.', en: 'TCP measures each round trip and keeps a moving average plus a variation term. If an acknowledgement is later than the average plus four variations, it retransmits.' },
  fact: {
    ar: 'RFC 6298 بيحسب: SRTT (متوسط الرحلة) وRTTVAR (تقلّب الرحلة)، وRTO = SRTT + 4×RTTVAR بحد أدنى 1 ثانية (وبعض الأنظمة 200 مللي). أول قياس: SRTT = R، وRTTVAR = R/2. بعد كده: RTTVAR = 0.75×RTTVAR + 0.25×|SRTT−R|، وSRTT = 0.875×SRTT + 0.125×R. كل إعادة إرسال بتضاعف الـRTO (exponential backoff) لحد حد أقصى. قاعدة Karn: القياس من مقطع اتعاد إرساله ميتستخدمش — لأنك مش عارف الـACK ده عن أي محاولة.',
    en: 'RFC 6298 keeps SRTT, the smoothed round-trip time, and RTTVAR, its variation, and sets RTO to SRTT plus four times RTTVAR with a one-second floor on many stacks. The first sample sets SRTT to R and RTTVAR to half of R; afterwards RTTVAR becomes 0.75 of itself plus 0.25 of the absolute error, and SRTT becomes 0.875 of itself plus 0.125 of the sample. Every retransmission doubles the RTO up to a ceiling. Karn\'s algorithm says never take a sample from a retransmitted segment, because you cannot tell which attempt the acknowledgement belongs to.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد التقلّب وشوف الـRTO بيكبر — TCP بيحمي نفسه من الإعادة الكتير.',
    en: '<b>Try this:</b> add jitter and watch the RTO grow: TCP protects itself from spurious retransmission.'
  },
  schematic: true,
  source: { label: 'RFC 6298 (computing TCP retransmission timer), RFC 1122', url: 'https://en.wikipedia.org/wiki/Retransmission_timeout' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var base = 40, jitter = 4;
    var samples = [], srtt = base, rttvar = base / 2, rto = 0;

    var mSrtt = api.metric({ label: { ar: 'SRTT', en: 'SRTT' }, unit: 'ms' });
    var mVar = api.metric({ label: { ar: 'التقلّب', en: 'RTTVAR' }, unit: 'ms' });
    var mRto = api.metric({ label: { ar: 'RTO', en: 'RTO' }, unit: 'ms' });
    var mSamples = api.metric({ label: { ar: 'قياسات', en: 'Samples' } });
    var fld = api.fields();

    function reset() { samples = []; srtt = base; rttvar = base / 2; rto = srtt + 4 * rttvar; }

    function sample() {
      // قياس جديد: الزمن الأساسي ± تقلّب عشوائي
      var r = Math.max(1, base + (Math.random() * 2 - 1) * jitter * 3);
      samples.push(r);
      if (samples.length === 1) { srtt = r; rttvar = r / 2; }
      else {
        rttvar = 0.75 * rttvar + 0.25 * Math.abs(srtt - r);
        srtt = 0.875 * srtt + 0.125 * r;
      }
      rto = Math.max(200, srtt + 4 * rttvar);
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y0 = h * 0.72, x0 = 40, x1 = w - 30;
      var maxR = Math.max(base * 2, jitter * 4 + base, 60);
      function Y(v) { return y0 - (v / maxR) * (h * 0.52); }

      // محور
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y0); ctx.stroke();

      // خط RTO و SRTT
      ctx.setLineDash([5, 4]); ctx.strokeStyle = '#ef6472';
      ctx.beginPath(); ctx.moveTo(x0, Y(rto)); ctx.lineTo(x1, Y(rto)); ctx.stroke();
      ctx.setLineDash([]);
      NET.text(ctx, 'RTO ' + rto.toFixed(0) + ' ms', x1, Y(rto) - 5, { size: 9.5, align: 'right', color: '#ef6472', mono: true });
      ctx.strokeStyle = 'rgba(55,214,194,.8)';
      ctx.beginPath(); ctx.moveTo(x0, Y(srtt)); ctx.lineTo(x1, Y(srtt)); ctx.stroke();
      NET.text(ctx, 'SRTT ' + srtt.toFixed(0) + ' ms', x1, Y(srtt) + 12, { size: 9.5, align: 'right', color: '#37d6c2', mono: true });

      // القياسات
      var n = Math.min(24, samples.length);
      for (var i = 0; i < n; i++) {
        var v = samples[samples.length - n + i];
        var x = x0 + (i / 23) * (x1 - x0);
        ctx.beginPath(); ctx.arc(x, Y(v), 3, 0, 6.3);
        ctx.fillStyle = '#f7b23f'; ctx.fill();
      }
      if (!samples.length) NET.text(ctx, api.t('اضغط «قياس» عشان يبدأ التقدير', 'press Sample to start estimating'),
        w / 2, h * 0.3, { size: 10.5, align: 'center', color: 'rgba(147,166,192,.9)' });

      mSrtt.set(srtt.toFixed(0));
      mVar.set(rttvar.toFixed(0));
      mRto.set(rto.toFixed(0));
      mSamples.set(String(samples.length));
      fld.set([
        { k: 'SRTT', v: srtt.toFixed(1) + ' ms' },
        { k: 'RTTVAR', v: rttvar.toFixed(1) + ' ms' },
        { k: 'RTO', v: rto.toFixed(0) + ' ms' },
        { k: api.t('المعادلة', 'formula'), v: 'SRTT + 4×RTTVAR' }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'زمن الرحلة الأساسي', en: 'Base RTT' }, min: 10, max: 120, step: 5, value: base,
      format: function (v) { return v + ' ms'; }, oninput: function (v) { base = v; reset(); draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'التقلّب', en: 'Jitter' }, min: 0, max: 20, step: 1, value: jitter,
      format: function (v) { return '±' + (v * 3) + ' ms'; }, oninput: function (v) { jitter = v; reset(); draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'قياس', en: 'Sample' }, onclick: sample });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { reset(); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> RTO مش رقم ثابت، هو تقدير حيّ. الهامش (4 أضعاف التقلّب) هو اللي بيمنع الإعادة الكاذبة — ولهذا شبكة متقلّبة بتبطّأ كل حاجة.',
      '<b>Takeaway:</b> The RTO is not a constant, it is a live estimate. The four-times-variation margin is what prevents spurious retransmission, which is why a jittery network slows everything down.'));
    reset();
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'fast-retransmit', num: 46, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h9l-2-2M20 16h-9l2 2"/><path d="M7 12h3M14 12h3" opacity=".5"/></svg>',
  title: { ar: 'تلات ACK مكررة = حزمة ضاعت', en: 'Three duplicate ACKs mean a packet is gone' },
  subtitle: { ar: 'إعادة الإرسال السريعة', en: 'Fast retransmit' },
  card: { ar: 'بدل ما يستنى المؤقّت (ثانية كاملة)، TCP بيعرف من التكرار إن حزمة ضاعت ويعيدها فورًا. نفس المشكلة، وقت أقل.', en: 'Instead of waiting out the timer, TCP reads the repeated acknowledgements and resends at once. Same problem, far less time.' },
  fact: {
    ar: 'لو حزمة في نص النافذة ضاعت، المستقبل بيستقبل اللي بعدها ويرد بنفس رقم التأكيد (المفقود). تلات ACK مكررة بتعتبر إشارة: المُرسل بيعيد الحزمة المفقودة فورًا (fast retransmit) وبيقلّل النافذة للنص (fast recovery). ده بيوفّر وقت الـRTO الكامل، اللي ممكن يكون مئات المللي ثانية. الفرق في الأرقام: إعادة بالمؤقّت = انتظار RTO، إعادة سريعة = RTT إضافي واحد تقريبًا.',
    en: 'If a segment is lost mid-window the receiver still gets the later ones and keeps acknowledging the same missing sequence number. Three duplicate ACKs are taken as a signal: the sender retransmits the missing segment immediately (fast retransmit) and halves its window (fast recovery). That saves the full RTO, which can be hundreds of milliseconds. The difference in numbers: timer-based recovery waits the whole RTO, fast retransmit costs roughly one extra round trip.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل «إعادة سريعة» وشوف الاسترجاع بيتحوّل لانتظار المؤقّت — نفس الفقد، وقت أطول.',
    en: '<b>Try this:</b> switch fast retransmit off and recovery falls back to the timer: same loss, much longer wait.'
  },
  schematic: true,
  source: { label: 'RFC 5681 §3.2 (fast retransmit/fast recovery), RFC 6582 (NewReno)', url: 'https://en.wikipedia.org/wiki/TCP_congestion_control#Fast_retransmit' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var fast = true, rto = 300, rtt = 40;
    var lost = 3, total = 8;

    var mTime = api.metric({ label: { ar: 'زمن الاسترجاع', en: 'Recovery' }, unit: 'ms' });
    var mDup = api.metric({ label: { ar: 'ACKs مكررة', en: 'Dup ACKs' } });
    var mMode = api.metric({ label: { ar: 'الأسلوب', en: 'Method' }, unit: '' });
    var mGain = api.metric({ label: { ar: 'المكسب', en: 'Saved' }, unit: 'ms' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var segW = Math.min(52, (w - 60) / total), y = h * 0.34;
      for (var i = 0; i < total; i++) {
        var x = 30 + i * segW;
        var isLost = i + 1 === lost;
        ctx.fillStyle = isLost ? 'rgba(239,100,114,.25)' : 'rgba(55,214,194,.18)';
        ctx.strokeStyle = isLost ? '#ef6472' : '#37d6c2'; ctx.lineWidth = isLost ? 1.9 : 1;
        NET.rr(ctx, x + 1, y, segW - 3, 26, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, String(i + 1), x + segW / 2, y + 17, { size: 9, align: 'center', color: isLost ? '#ef6472' : '#37d6c2', mono: true });
        if (isLost) NET.text(ctx, 'X', x + segW / 2, y - 6, { size: 10, align: 'center', color: '#ef6472' });
      }
      // ACKs المكررة
      var ackY = y + 52;
      for (var k = 0; k < 3; k++) {
        var ax = 30 + (lost) * segW + k * 34;
        NET.pkt(ctx, ax, ackY, 'ACK ' + lost, { color: '#f7b23f', w: 52, h: 16 });
      }
      NET.text(ctx, api.t('٣ تأكيدات مكررة لنفس الرقم', 'three duplicate ACKs for the same number'), w / 2, ackY + 26,
        { size: 9.5, align: 'center', color: 'rgba(147,166,192,.9)' });

      var time = fast ? rtt * 1.2 : rto;
      NET.text(ctx, fast ? api.t('إعادة سريعة بعد RTT واحد', 'fast retransmit after one RTT')
        : api.t('انتظار المؤقّت كامل', 'waiting the full timer'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: fast ? '#5bd97a' : '#ef6472' });

      mTime.set(time.toFixed(0));
      mDup.set(fast ? '3' : '3');
      mMode.set(fast ? api.t('سريع', 'fast') : api.t('مؤقّت', 'timer'));
      mGain.set((rto - time).toFixed(0));
      fld.set([
        { k: 'RTO', v: rto + ' ms' },
        { k: 'RTT', v: rtt + ' ms' },
        { k: api.t('المفقود', 'lost'), v: '#' + lost },
        { k: api.t('الاسترجاع', 'recovery'), v: time.toFixed(0) + ' ms' }
      ], api.t('الأرقام', 'numbers'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'إعادة سريعة', en: 'Fast retransmit' }, value: true,
      onLabel: { ar: 'مفعّلة', en: 'on' }, offLabel: { ar: 'مقفولة', en: 'off' },
      onchange: function (v) { fast = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'RTO', en: 'RTO' }, min: 100, max: 1000, step: 50, value: rto,
      format: function (v) { return v + ' ms'; }, oninput: function (v) { rto = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'الحزمة المفقودة', en: 'Lost segment' }, min: 2, max: 6, step: 1, value: lost,
      oninput: function (v) { lost = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الفقد مش كارثة لو عرفت بيه بسرعة. الفرق بين RTO وRTT هو الفرق بين ثانية و40 مللي — وده الفرق بين موقع سريع وموقع بطيء.',
      '<b>Takeaway:</b> Loss is not the disaster; slow detection is. The gap between the RTO and one RTT is the gap between a second and 40 ms, and that is the gap between a fast site and a slow one.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'aimd', num: 47, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 18l4-8 3 8 4-10 3 10 4-6"/></svg>',
  title: { ar: 'زوّد بالراحة، قلّل بسرعة: منشار AIMD', en: 'Climb gently, cut hard: the AIMD sawtooth' },
  subtitle: { ar: 'التحكم في الازدحام', en: 'Congestion control' },
  card: { ar: 'TCP بيزيد نافذته حزمة كل رحلة، ولما يحس بفقد بيقصّها للنص. النتيجة موجة صاعدة وهابطة — وده عدل بين المتسابقين.', en: 'TCP adds one segment per round trip and halves the window on loss. The result is a rising and falling wave, and that shape is what keeps competitors fair.' },
  fact: {
    ar: 'AIMD (RFC 5681): الزيادة الجمعية — نافذة الازدحام بتزيد حزمة واحدة كل RTT (أو حزمتين لو النافذة كبيرة، وده «الزيادة الجمعية» الحقيقية). النقصان الضربي — عند الفقد النافذة بتتقسّم على 2. السبب في الشكل ده: لو كل المتسابقين بيزيدوا جمعيًا، بيتجمعوا عند حد السعة، ولو نقصوا ضربيًا بيتوزّعوا بعدل. TCP CUBIC (الافتراضي في لينكس) بيستخدم دالة تكعيبية بدل الخط، فبيتعافى أسرع على المسافات الطويلة.',
    en: 'AIMD per RFC 5681: additive increase of one segment per round trip, or two when the window is large, and multiplicative decrease that halves the window on loss. The shape is the point: additive growth makes competitors converge on the capacity limit, and multiplicative cuts share the loss fairly. TCP CUBIC, the Linux default, replaces the line with a cubic curve so it recovers faster on long paths.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد نسبة الفقد وشوف المنشار بيبقى أضيق — النافذة مش بتلحق تكبر.',
    en: '<b>Try this:</b> raise the loss rate and the sawtooth narrows: the window never gets time to grow.'
  },
  schematic: true,
  source: { label: 'RFC 5681 §3.1 (AIMD), RFC 9438 (CUBIC)', url: 'https://en.wikipedia.org/wiki/Additive_increase/multiplicative_decrease' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var lossPct = 2, samples = [], cwnd = 10, t = 0;

    var mAvg = api.metric({ label: { ar: 'متوسط النافذة', en: 'Avg window' }, unit: 'seg' });
    var mMax = api.metric({ label: { ar: 'أقصى', en: 'Peak' }, unit: 'seg' });
    var mCuts = api.metric({ label: { ar: 'قصّات', en: 'Cuts' } });
    var mGood = api.metric({ label: { ar: 'كفاءة', en: 'Efficiency' }, unit: '%' });
    var fld = api.fields();

    function reset() { samples = []; cwnd = 10; t = 0; }

    function stepSim() {
      // كل خطوة = رحلة واحدة
      t++;
      if (Math.random() * 100 < lossPct) cwnd = Math.max(2, Math.floor(cwnd / 2));
      else cwnd = Math.min(60, cwnd + 1);
      samples.push(cwnd);
      if (samples.length > 60) samples.shift();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y0 = h * 0.78, x0 = 44, x1 = w - 20;
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y0); ctx.moveTo(x0, y0); ctx.lineTo(x0, h * 0.18); ctx.stroke();
      function Y(v) { return y0 - (v / 60) * (y0 - h * 0.18); }

      if (samples.length > 1) {
        ctx.beginPath();
        samples.forEach(function (v, i) {
          var x = x0 + (i / 59) * (x1 - x0);
          if (i === 0) ctx.moveTo(x, Y(v)); else ctx.lineTo(x, Y(v));
        });
        ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 2; ctx.stroke();
      }
      NET.text(ctx, api.t('نافذة الازدحام (حزمة)', 'congestion window (segments)'), x0, h * 0.16, { size: 9.5, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, api.t('الوقت (رحلات)', 'time (round trips)'), x1, y0 + 16, { size: 9.5, align: 'right', color: 'rgba(147,166,192,.9)' });

      var avg = samples.length ? samples.reduce(function (a, b) { return a + b; }, 0) / samples.length : 0;
      var peak = samples.length ? Math.max.apply(null, samples) : 0;
      var cuts = 0;
      for (var i = 1; i < samples.length; i++) if (samples[i] < samples[i - 1]) cuts++;
      mAvg.set(avg.toFixed(0));
      mMax.set(String(peak));
      mCuts.set(String(cuts));
      mGood.set((avg / 60 * 100).toFixed(0));
      fld.set([
        { k: api.t('الفقد', 'loss'), v: lossPct + '%' },
        { k: api.t('النافذة', 'cwnd'), v: String(cwnd) },
        { k: api.t('المتوسط', 'average'), v: avg.toFixed(0) },
        { k: api.t('القصّات', 'cuts'), v: String(cuts) }
      ], api.t('الحالة', 'state'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'نسبة الفقد', en: 'Loss rate' }, min: 0, max: 20, step: 1, value: lossPct,
      format: function (v) { return v + '%'; }, oninput: function (v) { lossPct = v; reset(); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'عشر رحلات', en: 'Ten round trips' },
      onclick: function () { for (var i = 0; i < 10; i++) stepSim(); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { reset(); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المنشار مش عيب، هو التصميم. الزيادة الجمعية بتخلي المتسابقين يتقاربوا، والنقصان الضربي بيمنع واحد من إنه ياخد كل السعة.',
      '<b>Takeaway:</b> The sawtooth is not a flaw, it is the design. Additive growth pulls competitors together and multiplicative cuts stop any one of them taking the whole link.'));
    reset();
    for (var i = 0; i < 40; i++) stepSim();
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'flow-vs-congestion', num: 48, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 8h6l3 4-3 4H3zM14 8h7M14 12h7M14 16h7" opacity=".8"/></svg>',
  title: { ar: 'مين اللي بيوقف الإرسال: المستقبل ولا الشبكة؟', en: 'Who stops the sender: the receiver or the network?' },
  subtitle: { ar: 'التحكم في التدفق مقابل الازدحام', en: 'Flow control vs congestion control' },
  card: { ar: 'نافذة المستقبل بتحمي المستقبل من الغرق، ونافذة الازدحام بتحمي الشبكة من الانهيار. المُرسل بيبعت بأقل الاتنين.', en: 'The receiver window protects the receiver from drowning; the congestion window protects the network from collapsing. The sender uses the smaller of the two.' },
  fact: {
    ar: 'التحكم في التدفق (flow control): المستقبل بيعلن نافذة استقبال (rwnd) في كل ACK، ولو المخزن بيتملى بيعلن نافذة صغيرة أو صفر — والمُرسل بيوقف. التحكم في الازدحام (congestion control): المُرسل بيقدّر سعة الشبكة بنافذة ازدحام (cwnd) وبيقصّها عند الفقد. الإرسال الفعلي = min(rwnd, cwnd). الفرق مهم في التشخيص: نافذة صفر معناها المستقبل بطيء، وفقد متكرر معناه الشبكة مضغوطة.',
    en: 'Flow control is the receiver advertising a receive window in every acknowledgement; when its buffer fills it advertises a small window or zero and the sender stops. Congestion control is the sender estimating the network\'s capacity with a congestion window and cutting it on loss. Actual sending is the smaller of the two. The distinction matters for diagnosis: a zero window means a slow receiver, while repeated loss means a congested network.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> صغّر نافذة المستقبل لصفر وشوف المُرسل بيقف — الشبكة سليمة، المشكلة في الطرف التاني.',
    en: '<b>Try this:</b> pull the receiver window to zero and the sender stops: the network is fine, the problem is the other end.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.4 (flow control), RFC 5681 (congestion control)', url: 'https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Flow_control' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var rwnd = 32, cwnd = 20;

    var mEff = api.metric({ label: { ar: 'الفعال', en: 'Effective' }, unit: 'KB' });
    var mLimit = api.metric({ label: { ar: 'المحدِّد', en: 'Limiter' }, unit: '' });
    var mRate = api.metric({ label: { ar: 'السرعة', en: 'Rate' }, unit: 'Mbps' });
    var mCause = api.metric({ label: { ar: 'السبب', en: 'Cause' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var eff = Math.min(rwnd, cwnd);
      var y = h * 0.30, x0 = 60, x1 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مُرسل', 'sender') });
      NET.dev(ctx, x1, y, 'server', { r: 13, color: '#f7b23f', label: api.t('مستقبل', 'receiver') });
      NET.link(ctx, x0 + 16, y, x1 - 16, y, { color: 'rgba(120,160,200,.4)' });

      // باكيتات في الهوا بنسبة الفعال
      var n = Math.max(1, Math.round(eff / 4));
      for (var i = 0; i < n; i++) {
        var px = x0 + 40 + (x1 - x0 - 80) * (i / Math.max(1, n));
        NET.pkt(ctx, px, y - 26, '▪', { color: rwnd <= cwnd ? '#f7b23f' : '#37d6c2', w: 12, h: 12, glow: false });
      }

      // شريطين: rwnd و cwnd
      var bars = [
        { n: 'rwnd ' + api.t('(المستقبل)', '(receiver)'), v: rwnd, col: '#f7b23f' },
        { n: 'cwnd ' + api.t('(الشبكة)', '(network)'), v: cwnd, col: '#37d6c2' }
      ];
      bars.forEach(function (b, i) {
        var by = h * 0.58 + i * 34, bw = (x1 - x0) * (b.v / 64);
        ctx.fillStyle = 'rgba(12,22,36,.9)'; NET.rr(ctx, x0, by, x1 - x0, 20, 3); ctx.fill();
        ctx.fillStyle = b.col + '55'; ctx.strokeStyle = b.col; ctx.lineWidth = 1.2;
        NET.rr(ctx, x0, by, Math.max(3, bw), 20, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, b.n, x0 + 6, by + 14, { size: 9.5, color: '#e8f0fa' });
        NET.text(ctx, b.v + ' KB', x1 - 6, by + 14, { size: 9.5, align: 'right', color: b.col, mono: true });
      });

      NET.text(ctx, rwnd <= cwnd ? api.t('المستقبل هو المحدِّد', 'the receiver is the limit') : api.t('الشبكة هي المحدِّدة', 'the network is the limit'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: rwnd <= cwnd ? '#f7b23f' : '#37d6c2' });

      mEff.set(String(eff));
      mLimit.set(rwnd <= cwnd ? api.t('المستقبل', 'receiver') : api.t('الشبكة', 'network'));
      mRate.set((eff * 8 / 100).toFixed(1));
      mCause.set(rwnd === 0 ? api.t('نافذة صفر', 'zero window') : api.t('عادي', 'normal'));
      fld.set([
        { k: 'rwnd', v: rwnd + ' KB' },
        { k: 'cwnd', v: cwnd + ' KB' },
        { k: api.t('الفعال', 'effective'), v: eff + ' KB' },
        { k: api.t('المعادلة', 'rule'), v: 'min(rwnd, cwnd)' }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'نافذة المستقبل rwnd', en: 'Receiver window' }, min: 0, max: 64, step: 2, value: rwnd,
      format: function (v) { return v + ' KB'; }, oninput: function (v) { rwnd = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نافذة الازدحام cwnd', en: 'Congestion window' }, min: 2, max: 64, step: 2, value: cwnd,
      format: function (v) { return v + ' KB'; }, oninput: function (v) { cwnd = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> رقمين مختلفين، ومصدرين مختلفين للمشكلة. لو الإرسال بطيء، أول سؤال: مين الأصغر — نافذة المستقبل ولا نافذة الازدحام؟',
      '<b>Takeaway:</b> Two numbers and two different failure sources. When throughput is low the first question is which is smaller: the receiver window or the congestion window.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'udp', num: 49, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="18" height="6" rx="2"/><path d="M7 9v6M12 9v6M17 9v6" opacity=".5"/></svg>',
  title: { ar: 'ثمانية بايت وبس: UDP', en: 'Eight bytes and nothing else: UDP' },
  subtitle: { ar: 'السرعة بدون ضمانات', en: 'Speed without promises' },
  card: { ar: 'UDP مفيش فيه مصافحة ولا تأكيد ولا إعادة إرسال. بياخد الرسالة ويبعتها. عشان كده الألعاب وDNS والفيديو بتحبه.', en: 'UDP has no handshake, no acknowledgement, no retransmission. It takes the datagram and sends it, which is why DNS, games and video like it.' },
  fact: {
    ar: 'هيدر UDP 8 بايت بس: منفذ المصدر، منفذ الوجهة، الطول، والفحص (اختياري في IPv4). كل رسالة مستقلة — مفيش ترتيب ولا إعادة إرسال ولا التحكم في تدفق. لو رسالة ضاعت، ضاعت. الفايدة: تأخير أقل، وإمكانية بث لعدة مستقبلين، ورؤوس صغيرة (8 مقابل 20+). الاستخدام: DNS (طلب/رد صغير، وإعادة المحاولة على مستوى التطبيق)، VoIP والفيديو (رسالة قديمة مش مفيدة)، الألعاب (تحديث الحالة)، وQUIC (اللي بنى الضمانات فوق UDP في التطبيق).',
    en: 'The UDP header is only eight bytes: source port, destination port, length and a checksum that is optional over IPv4. Each datagram is independent, with no ordering, no retransmission and no flow control: if one is lost, it is lost. The gains are lower latency, the ability to send to many receivers at once, and small headers of eight bytes against twenty or more. That is why DNS uses it for small queries with retries in the application, why voice and video prefer it since a late frame is worthless, why games use it for state updates, and why QUIC rebuilt its guarantees above UDP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين TCP وUDP بنفس نسبة الفقد وشوف الفرق في التأخير والضمان.',
    en: '<b>Try this:</b> switch between TCP and UDP at the same loss rate and compare delay against guarantee.'
  },
  schematic: true,
  source: { label: 'RFC 768 (UDP), RFC 8085 (UDP usage guidelines)', url: 'https://en.wikipedia.org/wiki/User_Datagram_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var proto = 'udp', loss = 5;

    var mHdr = api.metric({ label: { ar: 'الهيدر', en: 'Header' }, unit: 'B' });
    var mDelay = api.metric({ label: { ar: 'التأخير', en: 'Delay' }, unit: 'ms' });
    var mGuar = api.metric({ label: { ar: 'ضمان الوصول', en: 'Delivery' }, unit: '' });
    var mOver = api.metric({ label: { ar: 'حِمل', en: 'Overhead' }, unit: '%' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var isUdp = proto === 'udp';
      var segs = isUdp ? [
        { n: api.t('منفذ المصدر', 'src port'), b: 2, c: '#37d6c2' },
        { n: api.t('منفذ الوجهة', 'dst port'), b: 2, c: '#4aa8e0' },
        { n: api.t('الطول', 'length'), b: 2, c: '#f7b23f' },
        { n: api.t('الفحص', 'checksum'), b: 2, c: '#e879a6' },
        { n: api.t('البيانات', 'data'), b: 20, c: '#5bd97a' }
      ] : [
        { n: api.t('منافذ', 'ports'), b: 4, c: '#37d6c2' },
        { n: 'seq', b: 4, c: '#9a8cf8' }, { n: 'ack', b: 4, c: '#9a8cf8' },
        { n: api.t('أعلام+نافذة', 'flags+win'), b: 6, c: '#f7b23f' },
        { n: api.t('فحص', 'checksum'), b: 2, c: '#e879a6' },
        { n: api.t('البيانات', 'data'), b: 20, c: '#5bd97a' }
      ];
      NET.strip(ctx, 24, h * 0.30, w - 48, 40, segs, { span: 40, min: 12, size: 9 });

      // الخط الزمني: UDP بيبعت على طول، TCP بيستنى مصافحة
      var y = h * 0.66;
      NET.dev(ctx, 60, y, 'host', { r: 12, color: '#37d6c2', label: api.t('مُرسل', 'sender') });
      NET.dev(ctx, w - 60, y, 'server', { r: 12, color: '#f7b23f', label: api.t('مستقبل', 'receiver') });
      NET.link(ctx, 74, y, w - 74, y, { color: 'rgba(120,160,200,.35)' });
      if (isUdp) {
        NET.pkt(ctx, w * 0.5, y - 20, api.t('بيانات', 'data'), { color: '#5bd97a', w: 50, h: 16 });
        NET.text(ctx, api.t('بيانات على طول — بدون مصافحة', 'straight to data, no handshake'), w / 2, y + 26, { size: 9.5, align: 'center', color: '#5bd97a' });
      } else {
        NET.pkt(ctx, w * 0.34, y - 20, 'SYN', { color: '#37d6c2', w: 34, h: 15 });
        NET.pkt(ctx, w * 0.5, y + 18, 'SYN-ACK', { color: '#f7b23f', w: 54, h: 15 });
        NET.pkt(ctx, w * 0.66, y - 20, 'ACK', { color: '#37d6c2', w: 34, h: 15 });
        NET.text(ctx, api.t('٣ رسائل قبل أول بايت', 'three messages before the first byte'), w / 2, y + 44, { size: 9.5, align: 'center', color: '#f7b23f' });
      }

      mHdr.set(isUdp ? '8' : '20');
      mDelay.set(isUdp ? String(Math.round(loss * 0.4)) : String(Math.round(loss * 0.4) + 40));
      mGuar.set(isUdp ? api.t('لأ', 'no') : api.t('نعم', 'yes'));
      mOver.set(((isUdp ? 8 : 20) / (isUdp ? 28 : 40) * 100).toFixed(0));
      fld.set([
        { k: 'proto', v: isUdp ? '17 (UDP)' : '6 (TCP)' },
        { k: api.t('الهيدر', 'header'), v: isUdp ? '8 B' : '20 B' },
        { k: api.t('الترتيب', 'ordering'), v: isUdp ? api.t('لأ', 'no') : api.t('نعم', 'yes') },
        { k: api.t('إعادة الإرسال', 'retransmit'), v: isUdp ? api.t('لأ', 'no') : api.t('نعم', 'yes') }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'البروتوكول', en: 'Protocol' },
      options: [{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }],
      value: 'udp', onchange: function (v) { proto = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'نسبة الفقد', en: 'Loss rate' }, min: 0, max: 20, step: 1, value: loss,
      format: function (v) { return v + '%'; }, oninput: function (v) { loss = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> UDP مش «TCP أرخص»، هو اختيار مختلف: بتقبل تفقد رسالة عشان تكسب تأخير. لو محتاج الضمان، ابنيه فوقه — ده اللي QUIC عمله.',
      '<b>Takeaway:</b> UDP is not a cheaper TCP, it is a different trade: accept losing datagrams to buy latency. If you need guarantees, build them on top, which is exactly what QUIC did.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ports-5tuple', num: 50, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 9h16M4 15h16M9 4v16M15 4v16" opacity=".4"/></svg>',
  title: { ar: 'الاتصال مش جهازين، هو خمس قيم', en: 'A connection is not two machines, it is five values' },
  subtitle: { ar: 'المنافذ والخماسي', en: 'Ports and the five-tuple' },
  card: { ar: 'السيرفر بيفرّق بين مليون عميل بنفس العنوان بالمنافذ. الاتصال = (مصدر، منفذ مصدر، وجهة، منفذ وجهة، بروتوكول).', en: 'A server tells a million clients apart by ports. A connection is source address, source port, destination address, destination port and protocol.' },
  fact: {
    ar: 'المنافذ 16 بت (0-65,535): 0-1023 منافذ معروفة (80 HTTP، 443 HTTPS، 53 DNS، 22 SSH، 25 SMTP)، 1024-49151 مسجّلة، 49152-65535 مؤقتة (ephemeral) بياخدها العميل. الخماسي (5-tuple) هو اللي بيعرّف الاتصال: (IP مصدر، منفذ مصدر، IP وجهة، منفذ وجهة، بروتوكول). عشان كده السيرفر بيقدر يخدم آلاف الاتصالات على منفذ 443 واحد — كل واحد ليه منفذ مصدر مختلف. وNAT بيعتمد على نفس الفكرة في جدول الترجمة.',
    en: 'Ports are 16 bits, 0 to 65,535: 0 to 1023 are well known (80 HTTP, 443 HTTPS, 53 DNS, 22 SSH, 25 SMTP), 1024 to 49151 are registered, and 49152 to 65535 are ephemeral and chosen by the client. The five-tuple defines a connection: source address, source port, destination address, destination port and protocol. That is how a server serves thousands of connections on one port 443, each with a different client port, and it is the same key NAT uses in its translation table.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر منفذ العميل وشوف الاتصال بيتغيّر — نفس الجهازين، اتصال مختلف.',
    en: '<b>Try this:</b> change the client port: same two machines, a different connection.'
  },
  schematic: true,
  source: { label: 'RFC 9293 §3.1, RFC 6335 (port registry), RFC 4787 (NAT behavioural requirements)', url: 'https://en.wikipedia.org/wiki/Port_(computer_networking)' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var cport = 49152, sport = 443;

    var mTuple = api.metric({ label: { ar: 'الخماسي', en: 'Five-tuple' }, unit: '' });
    var mKind = api.metric({ label: { ar: 'نوع المنفذ', en: 'Port kind' }, unit: '' });
    var mConns = api.metric({ label: { ar: 'اتصالات ممكنة', en: 'Connections' } });
    var mService = api.metric({ label: { ar: 'الخدمة', en: 'Service' }, unit: '' });
    var fld = api.fields();

    function kindOf(p) { return p < 1024 ? api.t('معروف', 'well known') : p < 49152 ? api.t('مسجّل', 'registered') : api.t('مؤقت', 'ephemeral'); }
    function serviceOf(p) {
      var m = { 80: 'HTTP', 443: 'HTTPS', 53: 'DNS', 22: 'SSH', 25: 'SMTP', 3306: 'MySQL', 5432: 'PostgreSQL' };
      return m[p] || '—';
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.32, x0 = 70, x1 = w - 70;
      NET.dev(ctx, x0, y, 'host', { r: 14, color: '#37d6c2', label: api.t('عميل', 'client'), sub: '192.168.1.10' });
      NET.dev(ctx, x1, y, 'server', { r: 14, color: '#f7b23f', label: api.t('سيرفر', 'server'), sub: '93.184.216.34' });
      NET.arrow(ctx, x0 + 18, y, x1 - 18, y, { color: 'rgba(55,214,194,.8)' });
      NET.text(ctx, cport + ' → ' + sport, w / 2, y - 10, { size: 11, align: 'center', color: '#37d6c2', mono: true });

      // الخماسي كخمس خلايا
      var labels = [
        { k: 'src IP', v: '192.168.1.10' }, { k: 'src port', v: String(cport) },
        { k: 'dst IP', v: '93.184.216.34' }, { k: 'dst port', v: String(sport) }, { k: 'proto', v: 'TCP' }
      ];
      var cw = (w - 60) / 5;
      labels.forEach(function (L, i) {
        var x = 30 + i * cw;
        ctx.fillStyle = 'rgba(55,214,194,.14)'; ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.2;
        NET.rr(ctx, x + 2, h * 0.60, cw - 6, 46, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, L.k, x + cw / 2, h * 0.60 + 17, { size: 9, align: 'center', color: 'rgba(147,166,192,.95)', mono: true });
        NET.text(ctx, L.v, x + cw / 2, h * 0.60 + 34, { size: 10, align: 'center', color: '#37d6c2', mono: true });
      });

      mTuple.set('5 ' + api.t('قيم', 'values'));
      mKind.set(kindOf(cport));
      mConns.set('64,512');
      mService.set(serviceOf(sport));
      fld.set([
        { k: api.t('منفذ العميل', 'client port'), v: cport + ' (' + kindOf(cport) + ')' },
        { k: api.t('منفذ الخدمة', 'service port'), v: sport + ' ' + serviceOf(sport) },
        { k: api.t('النطاق المؤقت', 'ephemeral'), v: '49152-65535' },
        { k: api.t('الخماسي', 'tuple'), v: 'srcIP,srcP,dstIP,dstP,proto' }
      ], api.t('الاتصال', 'the connection'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'منفذ العميل', en: 'Client port' }, min: 49152, max: 49200, step: 1, value: cport,
      oninput: function (v) { cport = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'منفذ الخدمة', en: 'Service port' },
      options: [{ value: 443, label: 'HTTPS' }, { value: 80, label: 'HTTP' }, { value: 53, label: 'DNS' }, { value: 22, label: 'SSH' }],
      value: 443, onchange: function (v) { sport = Number(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الجهاز مش الاتصال. الخماسي هو الهوية الحقيقية، ولهذا NAT وجدوله بيعتمدوا عليه، والسيرفر بيخدم آلاف العملاء على منفذ واحد.',
      '<b>Takeaway:</b> The machine is not the connection. The five-tuple is the real identity, which is what NAT tables key on and how a server serves thousands of clients on one port.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'window-scaling', num: 51, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 16l4-6 4 6 4-8 4 8"/><path d="M4 20h16" opacity=".4"/></svg>',
  title: { ar: 'خانة 16 بت مش كفاية للمسافات', en: 'Sixteen bits is not enough for long paths' },
  subtitle: { ar: 'تحجيم النافذة و MSS', en: 'Window scaling and MSS' },
  card: { ar: 'حقل النافذة 16 بت = 65,535 بايت بس. على خط 1 جيجابت بزمن 200 مللي، ده يغطي 0.3% من السعة — فالمعيار ضاف مضاعف.', en: 'The window field is 16 bits, so 65,535 bytes. On a 1 Gbps link with 200 ms of RTT that covers 0.3% of capacity, so the standard added a shift multiplier.' },
  fact: {
    ar: 'خيار window scaling (RFC 7323) بيتفق عليه في المصافحة: كل طرف بيبعت «shift» من 0 لـ14، والنافذة الفعلية = القيمة × 2^shift. أقصى نافذة = 65,535 × 2^14 ≈ 1 جيجابايت. الخيار التاني المهم MSS (Maximum Segment Size): أكبر حمولة TCP في مقطع واحد، افتراضيًا 1460 بايت على إيثرنت (1500 − 20 IP − 20 TCP). الطرفان بيعلنوا MSS بتاعهم في الـSYN، وكل واحد بيبعت بحجم التاني.',
    en: 'The window scaling option (RFC 7323) is agreed in the handshake: each side sends a shift from 0 to 14, and the effective window is the field times two to that power, so the maximum becomes about 1 GB. The other option that matters is MSS, the largest TCP payload in one segment, 1460 bytes on Ethernet by default, which is 1500 minus the IP and TCP headers. Each side announces its MSS in the SYN and sends at the other side\'s size.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل التحجيم وشوف السرعة بتقع على خط سريع بعيد، وبعدين افتحه.',
    en: '<b>Try this:</b> turn scaling off and throughput collapses on a fast, distant link; turn it back on.'
  },
  schematic: true,
  source: { label: 'RFC 7323 (window scale, timestamps), RFC 879 (MSS)', url: 'https://en.wikipedia.org/wiki/TCP_window_scale_option' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var scaling = true, shift = 7, mbps = 1000, rtt = 200;

    var mWin = api.metric({ label: { ar: 'النافذة', en: 'Window' }, unit: 'KB' });
    var mCeil = api.metric({ label: { ar: 'السقف', en: 'Ceiling' }, unit: 'Mbps' });
    var mUse = api.metric({ label: { ar: 'من الخط', en: 'Of link' }, unit: '%' });
    var mMss = api.metric({ label: { ar: 'MSS', en: 'MSS' }, unit: 'B' });
    var fld = api.fields();

    function calc() {
      var win = 65535 * (scaling ? Math.pow(2, shift) : 1);
      var ceil = win * 8 / (rtt / 1000) / 1e6;
      return { win: win, ceil: ceil, use: Math.min(100, ceil / mbps * 100) };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 30, x1 = w - 30, y = h * 0.34;
      // شريط: سعة الخط مقابل ما النافذة بتسمح به
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, x0, y, x1 - x0, 26, 4); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = 'rgba(55,214,194,.45)'; ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.2;
      NET.rr(ctx, x0, y, Math.max(4, (x1 - x0) * (c.use / 100)), 26, 4); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('السعة الكاملة', 'full capacity'), x1 - 8, y - 8, { size: 9.5, align: 'right', color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, c.use.toFixed(c.use < 1 ? 2 : 0) + '%', x0 + 8, y + 18, { size: 11, color: '#37d6c2', mono: true });

      NET.text(ctx, api.t('نافذة', 'window') + ' ' + (c.win / 1024).toFixed(0) + ' KB → ' + c.ceil.toFixed(1) + ' Mbps',
        w / 2, h * 0.70, { size: 11, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, scaling ? api.t('التحجيم مفعّل: shift=' + shift, 'scaling on: shift=' + shift) : api.t('بدون تحجيم: 65,535 حد أقصى', 'no scaling: 65,535 ceiling'),
        w / 2, h - 12, { size: 10, align: 'center', color: scaling ? '#5bd97a' : '#ef6472' });

      mWin.set((c.win / 1024).toFixed(0));
      mCeil.set(c.ceil.toFixed(1));
      mUse.set(c.use.toFixed(c.use < 1 ? 2 : 0));
      mMss.set('1460');
      fld.set([
        { k: 'window field', v: '65,535' },
        { k: 'shift', v: scaling ? String(shift) : '0' },
        { k: api.t('الفعال', 'effective'), v: c.win + ' B' },
        { k: 'MSS', v: '1460 B' },
        { k: api.t('السقف', 'ceiling'), v: c.ceil.toFixed(1) + ' Mbps' }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'تحجيم النافذة', en: 'Window scaling' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { scaling = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'مضاعف التحجيم', en: 'Scale shift' }, min: 0, max: 14, step: 1, value: shift,
      format: function (v) { return '2^' + v; }, oninput: function (v) { shift = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'زمن الرحلة', en: 'RTT' }, min: 10, max: 400, step: 10, value: rtt,
      format: function (v) { return v + ' ms'; }, oninput: function (v) { rtt = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> النافذة هي سقف السرعة على أي مسافة. تحجيم النافذة مش تحسين اختياري — بدونه الخطوط السريعة البعيدة مش بتستغل.',
      '<b>Takeaway:</b> The window is the speed ceiling at any distance. Window scaling is not an optimisation; without it fast long links go unused.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'nagle', num: 52, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h6v6H4zM14 7h6v6h-6z" opacity=".5"/><path d="M10 10h4"/><path d="M12 16v4" opacity=".6"/></svg>',
  title: { ar: 'لمّ الرسائل الصغيرة بيوحّش التأخير', en: 'Batching small writes makes latency worse' },
  subtitle: { ar: 'خوارزمية Nagle وACK المتأخر', en: 'Nagle and delayed ACK' },
  card: { ar: 'Nagle بيمنع بعت حزم صغيرة كتير، وACK المتأخر بيستنى شوية. الاتنين بيقللوا الحِمل — وبيكسروا التطبيقات الحسّاسة للتأخير.', en: 'Nagle stops a flood of tiny packets and delayed ACK waits a moment. Both cut overhead, and both break latency-sensitive applications.' },
  fact: {
    ar: 'Nagle (RFC 896): لو فيه بيانات غير مؤكدة، متبعتش مقطع صغير — لمّ البيانات لحد ما يجي ACK أو تكفي حزمة كاملة. ACK المتأخر: المستقبل بيستنى لحد 500 مللي (أو 2 مقطع) قبل ما يبعت ACK. لما الاتنين يتجمعوا بيحصل «تأخير متبادل»: التطبيق بيبعت حرف، Nagle بيستنى الـACK، والمستقبل بيستنى بيانات أكتر قبل ما يبعت الـACK — فتأخير 40 مللي لكل حرف. الحل: TCP_NODELAY في التطبيقات التفاعلية (SSH، الألعاب، التداول).',
    en: 'Nagle (RFC 896) says: while data is unacknowledged, do not send a small segment; hold it until the ACK arrives or a full segment accumulates. Delayed ACK makes the receiver wait up to 500 ms or two segments before acknowledging. Together they produce mutual delay: the application writes one byte, Nagle waits for the ACK, the receiver waits for more data before acknowledging, and each byte costs tens of milliseconds. The fix is TCP_NODELAY in interactive applications such as SSH, games and trading.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل Nagle وشوف زمن الرسائل الصغيرة بينزل من 40 مللي لحوالي 1.',
    en: '<b>Try this:</b> turn Nagle off and small-message latency drops from about 40 ms to near one.'
  },
  schematic: true,
  source: { label: 'RFC 896 (Nagle), RFC 1122 §4.2.3.2 (delayed ACK)', url: 'https://en.wikipedia.org/wiki/Nagle%27s_algorithm' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var nagle = true, delayedAck = true, msgs = 4;

    var mDelay = api.metric({ label: { ar: 'لكل رسالة', en: 'Per message' }, unit: 'ms' });
    var mTotal = api.metric({ label: { ar: 'الإجمالي', en: 'Total' }, unit: 'ms' });
    var mPkts = api.metric({ label: { ar: 'حزم', en: 'Packets' } });
    var mEff = api.metric({ label: { ar: 'الحمولة', en: 'Payload' }, unit: 'B' });
    var fld = api.fields();

    function calc() {
      // تقدير: مع Nagle + ACK متأخر = 40 مللي لكل رسالة صغيرة، ومع إلغاء أي واحد بيقل
      var per = 1;
      if (nagle && delayedAck) per = 40;
      else if (nagle || delayedAck) per = 20;
      return { per: per, total: per * msgs, pkts: nagle ? Math.ceil(msgs / 2) : msgs };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 60, x1 = w - 60, y = h * 0.36;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('تطبيق', 'app') });
      NET.dev(ctx, x1, y, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      NET.link(ctx, x0 + 16, y, x1 - 16, y, { color: 'rgba(120,160,200,.4)' });

      for (var i = 0; i < msgs; i++) {
        var t = (i + 1) / (msgs + 1);
        var px = x0 + (x1 - x0) * t;
        var py = y - 22 - (nagle ? (i % 2) * 12 : 0);
        NET.pkt(ctx, px, py, '▪', { color: nagle ? '#f7b23f' : '#5bd97a', w: 12, h: 12, glow: false });
      }
      NET.text(ctx, api.t('رسائل صغيرة', 'small writes') + ': ' + msgs, w / 2, h * 0.62,
        { size: 10.5, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, api.t('التأخير', 'latency') + ': ' + c.per + ' ms ' + api.t('لكل رسالة', 'per message'),
        w / 2, h * 0.62 + 20, { size: 10.5, align: 'center', color: c.per > 10 ? '#ef6472' : '#5bd97a' });
      NET.text(ctx, nagle && delayedAck ? api.t('تأخير متبادل: كل واحد مستني التاني', 'mutual delay: each waits for the other') : api.t('مفيش انتظار متبادل', 'no mutual wait'),
        w / 2, h - 10, { size: 10, align: 'center', color: nagle && delayedAck ? '#ef6472' : '#5bd97a' });

      mDelay.set(String(c.per));
      mTotal.set(String(c.total));
      mPkts.set(String(c.pkts));
      mEff.set('1');
      fld.set([
        { k: 'Nagle', v: nagle ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: api.t('ACK متأخر', 'delayed ACK'), v: delayedAck ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: api.t('التأخير', 'latency'), v: c.per + ' ms' },
        { k: api.t('الحزم', 'packets'), v: String(c.pkts) }
      ], api.t('الحالة', 'state'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'Nagle', en: 'Nagle' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { nagle = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'ACK متأخر', en: 'Delayed ACK' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { delayedAck = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد الرسائل', en: 'Messages' }, min: 1, max: 8, step: 1, value: msgs,
      oninput: function (v) { msgs = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> تحسين الشبكة على حساب التأخير مش دايمًا مكسب. لو التطبيق تفاعلي، الحزم الصغيرة الكتير أرخص من انتظار 40 مللي.',
      '<b>Takeaway:</b> Saving bandwidth at the cost of latency is not always a win. In an interactive application, many small packets are cheaper than a 40 ms wait.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'quic', num: 53, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h4l2-6 4 12 2-6h4"/></svg>',
  title: { ar: 'QUIC: نفس الضمانات فوق UDP', en: 'QUIC: the same guarantees, built on UDP' },
  subtitle: { ar: '0-RTT وتدفقات مستقلة', en: '0-RTT and independent streams' },
  card: { ar: 'QUIC بياخد UDP السريع ويبني فوقه الترتيب والتشفير، كل ده في التطبيق — فمفيش رأس الطابور المسدود ولا مصافحة زيادة.', en: 'QUIC takes fast UDP and rebuilds ordering and encryption above it, in the application, so there is no head-of-line blocking and no extra handshake.' },
  fact: {
    ar: 'QUIC (RFC 9000) مبني فوق UDP. المصافحة بتدمج TCP وTLS في رحلة واحدة (1-RTT) أو صفر (0-RTT لو الاتصال معروف). كل تدفق (stream) مستقل: ضياع حزمة في تدفق مش بيوقف التدفقات التانية — وده يحل مشكلة رأس الطابور في HTTP/2 فوق TCP. التشفير إجباري، ومعرّف الاتصال (connection ID) بيخلّي الاتصال يفضل شغال لما الشبكة تتغير (من Wi-Fi لـ4G). التكلفة: بعض الجدران النارية بتحجب UDP، وده بيحتاج fallback لـTCP.',
    en: 'QUIC (RFC 9000) runs over UDP. The handshake folds TCP and TLS into one round trip, or zero when the connection is already known. Each stream is independent, so a lost packet in one does not stall the others, which is what fixes the head-of-line blocking HTTP/2 suffered over TCP. Encryption is mandatory, and a connection ID keeps the connection alive when the network changes, as it does moving from Wi-Fi to cellular. The cost is that some firewalls block UDP, so a TCP fallback is still needed.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين TCP وQUIC وشوف عدد الرحلات قبل أول بايت بيانات.',
    en: '<b>Try this:</b> switch between TCP and QUIC and count the round trips before the first data byte.'
  },
  schematic: true,
  source: { label: 'RFC 9000 (QUIC), RFC 9001 (TLS in QUIC), RFC 9114 (HTTP/3)', url: 'https://en.wikipedia.org/wiki/QUIC' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var proto = 'quic', resumed = false;

    var mRtt = api.metric({ label: { ar: 'رحلات قبل البيانات', en: 'RTTs to data' } });
    var mHol = api.metric({ label: { ar: 'رأس طابور', en: 'HOL block' }, unit: '' });
    var mHdr = api.metric({ label: { ar: 'طبقات', en: 'Layers' }, unit: '' });
    var mEnc = api.metric({ label: { ar: 'تشفير', en: 'Encryption' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var rtts = proto === 'quic' ? (resumed ? 0 : 1) : (resumed ? 1 : 3);
      var x0 = 50, x1 = w - 50, y = h * 0.34;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('عميل', 'client') });
      NET.dev(ctx, x1, y, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      NET.link(ctx, x0 + 16, y, x1 - 16, y, { color: 'rgba(120,160,200,.4)' });

      // خط زمني للرحلات
      for (var i = 0; i < Math.max(1, rtts); i++) {
        var x = x0 + 40 + i * 54;
        NET.pkt(ctx, x, y - 26, api.t('رحلة', 'RTT') + ' ' + (i + 1), { color: '#9a8cf8', w: 58, h: 15 });
      }
      NET.text(ctx, proto === 'quic' ? api.t('QUIC: TLS جوه المصافحة', 'QUIC: TLS inside the handshake')
        : api.t('TCP + TLS: مصافحة TCP ثم TLS', 'TCP + TLS: handshake then TLS'),
        w / 2, h * 0.62, { size: 10.5, align: 'center', color: '#e8f0fa' });

      // التدفقات: ضياع في واحد
      var sy = h * 0.76;
      for (var k = 0; k < 3; k++) {
        var bx = w * 0.2 + k * (w * 0.22);
        var blocked = proto === 'tcp' && k > 0;
        ctx.fillStyle = blocked ? 'rgba(239,100,114,.25)' : 'rgba(55,214,194,.22)';
        ctx.strokeStyle = blocked ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1.2;
        NET.rr(ctx, bx, sy, w * 0.18, 18, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, api.t('تدفق', 'stream') + ' ' + (k + 1), bx + w * 0.09, sy + 13,
          { size: 8.5, align: 'center', color: blocked ? '#ef6472' : '#37d6c2' });
      }
      NET.text(ctx, proto === 'quic' ? api.t('ضياع في تدفق مش بيوقف الباقي', 'a loss in one stream does not stall the rest')
        : api.t('ضياع في تدفق بيوقف كل التدفقات', 'a loss in one stream stalls them all'),
        w / 2, h - 8, { size: 10, align: 'center', color: proto === 'quic' ? '#5bd97a' : '#ef6472' });

      mRtt.set(String(rtts));
      mHol.set(proto === 'quic' ? api.t('لأ', 'no') : api.t('نعم', 'yes'));
      mHdr.set(proto === 'quic' ? 'UDP + QUIC' : 'TCP + TLS');
      mEnc.set(proto === 'quic' ? api.t('إجباري', 'mandatory') : api.t('اختياري', 'optional'));
      fld.set([
        { k: api.t('الأساس', 'underlay'), v: proto === 'quic' ? 'UDP' : 'TCP' },
        { k: api.t('الرحلات', 'RTTs'), v: String(rtts) },
        { k: api.t('التدفقات', 'streams'), v: proto === 'quic' ? api.t('مستقلة', 'independent') : api.t('متسلسلة', 'serialised') },
        { k: api.t('التشفير', 'encryption'), v: proto === 'quic' ? api.t('إجباري', 'mandatory') : api.t('TLS منفصل', 'TLS on top') }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'النقل', en: 'Transport' },
      options: [{ value: 'quic', label: 'QUIC' }, { value: 'tcp', label: api.t('TCP + TLS', 'TCP + TLS') }],
      value: 'quic', onchange: function (v) { proto = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'اتصال سابق', en: 'Previous connection' }, value: false,
      onLabel: { ar: 'معروف (0-RTT)', en: 'known (0-RTT)' }, offLabel: { ar: 'جديد', en: 'new' },
      onchange: function (v) { resumed = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QUIC مش «UDP أسرع»، هو إعادة بناء الضمانات في مكان تقدر تطوّره. الفايدة الحقيقية: رحلة أقل وتدفقات مش بتحبس بعض.',
      '<b>Takeaway:</b> QUIC is not faster UDP, it is the guarantees rebuilt where they can be evolved. The real gains are one round trip less and streams that do not block each other.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'tcp-vs-udp-bench', num: 54, category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 18V6M5 12h5l3-4 3 8 3-4h2" opacity=".8"/></svg>',
  title: { ar: 'نفس الشبكة، بروتوكولين، نتيجة مختلفة', en: 'Same network, two protocols, different outcome' },
  subtitle: { ar: 'TCP وUDP تحت الفقد', en: 'TCP and UDP under loss' },
  card: { ar: 'حط نفس نسبة الفقد على الاتنين: TCP بيضمن الوصول بس بيبطّأ، وUDP بيفضل سريع بس بيرمي اللي يضيع.', en: 'Apply the same loss to both: TCP guarantees delivery and slows down, UDP stays fast and drops what it loses.' },
  fact: {
    ar: 'مع فقد 5%: TCP هيعيد الإرسال ويقلّل نافذته (AIMD)، فزمن إكمال الملف بيطول، لكن كل بايت بيوصل بالترتيب. UDP هيبعت كل الرسائل فورًا، وهيوصل 95% منها بس، ومفيش ترتيب مضمون. أي تطبيق محتاج الضمان فوق UDP لازم يبنيه بنفسه — ده اللي QUIC وWebRTC بيعملوه. القاعدة العملية: TCP لما الترتيب والوصول مهمين (ملفات، صفحات، بريد)، UDP لما الوقت أهم (صوت، فيديو، ألعاب).',
    en: 'At 5% loss TCP retransmits and shrinks its window through AIMD, so a file transfer takes longer but every byte arrives in order. UDP sends everything immediately, about 95% arrives, and order is not guaranteed. Any application needing guarantees above UDP has to build them, which is what QUIC and WebRTC do. The practical rule: TCP when order and delivery matter, as with files, pages and mail; UDP when time matters, as with voice, video and games.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الفقد لـ20% — TCP بيقعد دقايق، وUDP لسه بيخلص في ثانية بس ناقص.',
    en: '<b>Try this:</b> raise loss to 20%: TCP crawls for minutes while UDP still finishes in a second, minus the losses.'
  },
  schematic: true,
  source: { label: 'RFC 9293, RFC 768, RFC 5681', url: 'https://en.wikipedia.org/wiki/User_Datagram_Protocol#Comparison_of_UDP_and_TCP' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var loss = 5, sizeMB = 2;

    var mTcp = api.metric({ label: { ar: 'TCP', en: 'TCP' }, unit: 's' });
    var mUdp = api.metric({ label: { ar: 'UDP', en: 'UDP' }, unit: 's' });
    var mDeliv = api.metric({ label: { ar: 'الواصل', en: 'Delivered' }, unit: '%' });
    var mRatio = api.metric({ label: { ar: 'الفرق', en: 'Ratio' }, unit: '×' });
    var fld = api.fields();

    function calc() {
      // تقدير: TCP مع إعادة إرسال، والزمن بيكبر أُسّيًا مع الفقد (Mathis et al.)
      var base = sizeMB * 8 / 100; // ثواني على 100 ميجابت بدون فقد
      var tcp = base * (1 + loss * loss * 2.2) / Math.max(0.05, 1 - loss / 100);
      var udp = base;
      return { tcp: tcp, udp: udp, deliv: 100 - loss };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var x0 = 40, x1 = w - 40, y = h * 0.36;
      var maxT = Math.max(c.tcp, c.udp, 1);

      [['TCP', c.tcp, '#37d6c2'], ['UDP', c.udp, '#f7b23f']].forEach(function (r, i) {
        var yy = y + i * 44;
        ctx.fillStyle = 'rgba(12,22,36,.9)'; NET.rr(ctx, x0, yy, x1 - x0, 24, 4); ctx.fill();
        ctx.fillStyle = r[2] + '55'; ctx.strokeStyle = r[2]; ctx.lineWidth = 1.2;
        NET.rr(ctx, x0, yy, Math.max(4, (x1 - x0) * (r[1] / maxT)), 24, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, r[0], x0 + 8, yy + 16, { size: 10.5, color: '#e8f0fa' });
        NET.text(ctx, r[1].toFixed(1) + ' s', x1 - 8, yy + 16, { size: 10.5, align: 'right', color: r[2], mono: true });
      });

      NET.text(ctx, api.t('ملف', 'file') + ' ' + sizeMB + ' MB · ' + api.t('فقد', 'loss') + ' ' + loss + '%', w / 2, 26,
        { size: 11, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, api.t('TCP بيوصل كل بايت بالترتيب، UDP بيوصل', 'TCP delivers every byte in order; UDP delivers')
        + ' ' + c.deliv + '%', w / 2, h - 12, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mTcp.set(c.tcp.toFixed(1));
      mUdp.set(c.udp.toFixed(1));
      mDeliv.set(String(c.deliv));
      mRatio.set((c.tcp / c.udp).toFixed(1));
      fld.set([
        { k: api.t('الحجم', 'size'), v: sizeMB + ' MB' },
        { k: api.t('الفقد', 'loss'), v: loss + '%' },
        { k: 'TCP', v: c.tcp.toFixed(1) + ' s' },
        { k: 'UDP', v: c.udp.toFixed(1) + ' s' },
        { k: api.t('الواصل', 'delivered'), v: c.deliv + '%' }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'نسبة الفقد', en: 'Loss rate' }, min: 0, max: 20, step: 1, value: loss,
      format: function (v) { return v + '%'; }, oninput: function (v) { loss = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم الملف', en: 'File size' }, min: 0.5, max: 20, step: 0.5, value: sizeMB,
      format: function (v) { return v.toFixed(1) + ' MB'; }, oninput: function (v) { sizeMB = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفيش بروتوكول «أحسن». فيه سؤال واحد: لو ضاع بايت، إيه أسوأ — إنك تستنى، ولا إن البايت يضيع؟ الإجابة هي اللي تحدد البروتوكول.',
      '<b>Takeaway:</b> No protocol is simply better. There is one question: if a byte is lost, which is worse, waiting or losing it? The answer picks the protocol.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dns-walk', num: 55, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16" opacity=".5"/></svg>',
  title: { ar: 'مين يعرف عنوان example.com؟', en: 'Who knows the address of example.com?' },
  subtitle: { ar: 'رحلة استعلام DNS', en: 'A DNS lookup, step by step' },
  card: { ar: 'المتصفح بيسأل مُخدّم DNS، وهو بيسأل الجذر، وبعدين .com، وبعدين السيرفر المسؤول. أربع خطوات لأول زيارة، وصفر بعدها لو الكاش موجود.', en: 'The browser asks its resolver, which asks the root, then .com, then the authoritative server. Four steps on a first visit, and none once the cache is warm.' },
  fact: {
    ar: 'الاستعلام التكراري (recursive) بيروح من جهازك لمُخدّم DNS (عادة بتاع المزوّد أو 8.8.8.8). المُخدّم بيعمل استعلامات متسلسلة: (1) الجذر «.» بيرد بعنوان سيرفر .com، (2) سيرفر .com بيرد بعنوان السيرفر المسؤول عن example.com، (3) السيرفر المسؤول بيرد بالعنوان النهائي (A/AAAA). كل ده في 20-120 مللي عادة، وبيتخزّن حسب TTL. الجذر فيه 13 «اسم» سيرفر (منطقيًا، فعليًا مئات النسخ بأي كاست).',
    en: 'A recursive query goes from your device to a resolver, usually the ISP one or a public resolver. The resolver walks the tree: the root returns the address of the .com servers, .com returns the authoritative server for example.com, and that server returns the final A or AAAA record. It takes 20 to 120 ms and is cached according to the TTL. The root is served by 13 named servers, which in practice are hundreds of anycast instances.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خطوة خطوة وشوف كل سيرفر بيرد بإيه، وبعدين فعّل الكاش وشوف الرحلة بتقصر.',
    en: '<b>Try this:</b> step through and read each answer, then turn the cache on and watch the walk collapse.'
  },
  schematic: true,
  source: { label: 'RFC 1034 / RFC 1035 (DNS), RFC 8499 (terminology)', url: 'https://en.wikipedia.org/wiki/Domain_Name_System' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var step = 0, cached = false;
    var STEPS = [
      { who: api.t('المُخدّم', 'resolver'), say: api.t('محتاج example.com', 'need example.com'), col: '#37d6c2' },
      { who: api.t('الجذر .', 'root .'), say: 'ask a.gtld-servers.net', col: '#9a8cf8' },
      { who: api.t('.com', '.com TLD'), say: 'ns1.example.com 203.0.113.5', col: '#4aa8e0' },
      { who: api.t('المسؤول', 'authoritative'), say: 'example.com A 93.184.216.34', col: '#f7b23f' }
    ];

    var mSteps = api.metric({ label: { ar: 'خطوات', en: 'Steps' } });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 'ms' });
    var mCache = api.metric({ label: { ar: 'الكاش', en: 'Cache' }, unit: '' });
    var mAnswer = api.metric({ label: { ar: 'النتيجة', en: 'Answer' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var eff = cached ? 1 : step;
      var nodes = [
        { x: w * 0.12, kind: 'host', label: api.t('جهازك', 'your PC') },
        { x: w * 0.36, kind: 'server', label: api.t('المُخدّم', 'resolver') },
        { x: w * 0.60, kind: 'cloud', label: api.t('الجذر', 'root') },
        { x: w * 0.78, kind: 'server', label: '.com' },
        { x: w * 0.92, kind: 'server', label: api.t('المسؤول', 'auth') }
      ];
      nodes.forEach(function (n, i) {
        NET.dev(ctx, n.x, h * 0.34, n.kind, {
          r: 12, color: i <= Math.min(4, eff + 1) ? '#37d6c2' : '#4a5a70', label: n.label
        });
        if (i < nodes.length - 1) NET.link(ctx, n.x + 14, h * 0.34, nodes[i + 1].x - 14, h * 0.34, { color: 'rgba(120,160,200,.3)' });
      });

      var list = cached ? [STEPS[0], { who: api.t('الكاش', 'cache'), say: '93.184.216.34', col: '#5bd97a' }] : STEPS.slice(0, Math.max(1, step + 1));
      list.forEach(function (s, i) {
        var y = h * 0.58 + i * 22;
        NET.text(ctx, s.who + ': ' + s.say, 30, y, { size: 10, color: s.col, mono: false });
      });

      mSteps.set(String(cached ? 1 : Math.max(1, step + 1)));
      mTime.set(String(cached ? 1 : [3, 25, 45, 60, 78][Math.min(4, step)]));
      mCache.set(cached ? api.t('إصابة', 'hit') : api.t('فاضي', 'miss'));
      mAnswer.set(cached || step >= 3 ? '93.184.216.34' : '—');
      fld.set([
        { k: 'query', v: 'example.com A' },
        { k: api.t('المُخدّم', 'resolver'), v: '8.8.8.8' },
        { k: api.t('النتيجة', 'answer'), v: cached || step >= 3 ? '93.184.216.34' : '—' },
        { k: 'TTL', v: '3600 s' }
      ], api.t('الاستعلام', 'the query'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة التالية', en: 'Next step' },
      onclick: function () { step = Math.min(4, step + 1); draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'الكاش', en: 'Cache' }, value: false,
      onLabel: { ar: 'فيه إصابة', en: 'hit' }, offLabel: { ar: 'فاضي', en: 'miss' },
      onchange: function (v) { cached = v; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { step = 0; cached = false; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> DNS شجرة مش جدول. كل مستوى بيعرف بس اللي تحته، والكاش هو اللي بيخلي الاستعلام التاني مجاني.',
      '<b>Takeaway:</b> DNS is a tree, not a table. Each level only knows what is below it, and the cache is what makes the second lookup free.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dns-records', num: 56, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h10M4 18h13" opacity=".8"/><circle cx="19" cy="12" r="1.6"/></svg>',
  title: { ar: 'الاسم الواحد بيحمل أنواع مختلفة', en: 'One name carries several kinds of answer' },
  subtitle: { ar: 'أنواع سجلات DNS', en: 'DNS record types' },
  card: { ar: 'A بيرجّع عنوان IPv4، AAAA لـIPv6، CNAME اسم تاني، MX بريد، TXT تحقق، NS خوادم الاسم.', en: 'A returns an IPv4 address, AAAA an IPv6 one, CNAME another name, MX mail servers, TXT verification text, NS the name servers.' },
  fact: {
    ar: 'أنواع أساسية: A (IPv4)، AAAA (IPv6)، CNAME (اسم مستعار — وممنوع مع أنواع تانية على نفس الاسم)، MX (سيرفر البريد مع أولوية)، TXT (نصوص تحقق ملكية النطاق وSPF وDKIM)، NS (خوادم الاسم المسؤولة)، SOA (بيانات المنطقة وأرقام التسلسل)، PTR (عكس: من العنوان للاسم)، SRV (خدمة ومنفذ)، CAA (مين مسموح له يصدر شهادات). النوع مهم: طلب A لاسم عنده CNAME بيرجع CNAME ثم A.',
    en: 'The core types: A for IPv4, AAAA for IPv6, CNAME for an alias, which cannot coexist with other types on the same name, MX for mail servers with a preference, TXT for domain verification, SPF and DKIM, NS for the delegated name servers, SOA for zone data and serial numbers, PTR for reverse lookups, SRV for service and port, and CAA for who may issue certificates. The type matters: asking for A on a name that holds a CNAME returns the CNAME first and then its address.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار TXT وشوف ليه كل نطاق عنده سجل TXT — التحقق من الملكية.',
    en: '<b>Try this:</b> pick TXT and see why every domain has one: proof of ownership.'
  },
  schematic: true,
  source: { label: 'RFC 1035 §3.2.2, RFC 3596 (AAAA), RFC 7208 (SPF), RFC 6844 (CAA)', url: 'https://en.wikipedia.org/wiki/List_of_DNS_record_types' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var TYPES = [
      { t: 'A', ar: 'عنوان IPv4', en: 'an IPv4 address', v: '93.184.216.34', c: '#37d6c2' },
      { t: 'AAAA', ar: 'عنوان IPv6', en: 'an IPv6 address', v: '2606:2800:220:1::248', c: '#4aa8e0' },
      { t: 'CNAME', ar: 'اسم مستعار', en: 'an alias', v: 'www → example.com', c: '#9a8cf8' },
      { t: 'MX', ar: 'سيرفر البريد', en: 'mail server', v: '10 mail.example.com', c: '#f7b23f' },
      { t: 'TXT', ar: 'نص تحقق/SPF', en: 'verification text', v: '"v=spf1 -all"', c: '#5bd97a' },
      { t: 'NS', ar: 'خوادم الاسم', en: 'name servers', v: 'ns1.example.com', c: '#e879a6' },
      { t: 'PTR', ar: 'عكس: عنوان لاسم', en: 'reverse lookup', v: '34.216.184.93 → host', c: '#7ed0ff' },
      { t: 'SOA', ar: 'بيانات المنطقة', en: 'zone authority', v: 'serial 2026122601', c: '#8fb4ff' }
    ];
    var idx = 0;

    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' }, unit: '' });
    var mVal = api.metric({ label: { ar: 'القيمة', en: 'Value' }, unit: '' });
    var mUse = api.metric({ label: { ar: 'الاستخدام', en: 'Use' }, unit: '' });
    var mCount = api.metric({ label: { ar: 'أنواع', en: 'Types' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = 22, rowH = Math.min(28, (h - 60) / TYPES.length);
      TYPES.forEach(function (T, i) {
        var on = i === idx;
        ctx.fillStyle = on ? T.c + '2e' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? T.c : 'rgba(120,160,200,.18)'; ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, 22, y + i * rowH, w - 44, rowH - 5, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, T.t, 34, y + i * rowH + rowH / 2, { size: 10.5, color: on ? T.c : 'rgba(200,215,235,.9)', mono: true });
        NET.text(ctx, api.pick(T), w - 34, y + i * rowH + rowH / 2,
          { size: 9.5, align: 'right', color: on ? T.c : 'rgba(147,166,192,.85)' });
      });
      NET.text(ctx, 'example.com  IN  ' + TYPES[idx].t + '  ' + TYPES[idx].v, w / 2, h - 10,
        { size: 10.5, align: 'center', color: '#e8f0fa', mono: true });

      mType.set(TYPES[idx].t);
      mVal.set(TYPES[idx].v);
      mUse.set(api.pick(TYPES[idx]));
      mCount.set(String(TYPES.length));
      fld.set([
        { k: api.t('النوع', 'type'), v: TYPES[idx].t },
        { k: api.t('القيمة', 'value'), v: TYPES[idx].v },
        { k: api.t('المعنى', 'meaning'), v: api.pick(TYPES[idx]) }
      ], api.t('السجل', 'the record'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'نوع السجل', en: 'Record type' }, min: 0, max: TYPES.length - 1, step: 1, value: 0,
      format: function (v) { return TYPES[v].t; }, oninput: function (v) { idx = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاسم مش عنوان، هو مفتاح لأنواع كتير من الإجابات. اللي بيحدد الإجابة هو النوع اللي سألت عنه.',
      '<b>Takeaway:</b> A name is not an address, it is a key to many kinds of answer. The type you ask for decides what comes back.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dns-ttl', num: 57, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/></svg>',
  title: { ar: 'TTL: الكاش بينفع، بس بيقدم', en: 'TTL: caching helps, but it goes stale' },
  subtitle: { ar: 'صلاحية السجل', en: 'Record lifetime' },
  card: { ar: 'كل سجل DNS ليه صلاحية بالثواني. TTL كبير = استعلامات أقل وتغيير أبطأ في الانتشار. صغير = تغيير سريع وحمل أعلى.', en: 'Every DNS record carries a lifetime in seconds. A long TTL means fewer queries and slower changes; a short TTL means fast changes and more load.' },
  fact: {
    ar: 'TTL بالثواني بيقول للمُخدّم والكاش: احتفظ بالسجل للمدة دي. TTL = 3600 يعني ساعة، و86400 يوم. قبل تغيير عنوان، المحترفين بيقلّلوا الـTTL لـ60-300 ثانية قبلها بيوم، وبعد التغيير بيرجّعوه. TTL = 0 معناه «متعتمدش» (بيتجاهله كتير من المُخدّمات). السلبية: سجل بـTTL طويل بيتغيّر، والناس هتفضل تروح للعنوان القديم لحد ما ينتهي.',
    en: 'The TTL in seconds tells resolvers and caches how long to keep the record: 3600 is an hour, 86400 a day. Before moving an address, operators lower the TTL to 60 or 300 a day ahead, make the change, and raise it again. A TTL of zero means do not cache, which many resolvers ignore anyway. The downside is that a record with a long TTL keeps sending people to the old address until it expires.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي TTL ساعة وشوف تغيير العنوان بياخد وقت قد إيه لحد ما الكل يشوفه.',
    en: '<b>Try this:</b> set the TTL to an hour and see how long a change takes to reach everyone.'
  },
  schematic: true,
  source: { label: 'RFC 1035 §3.2.1 (TTL), RFC 2181 §8', url: 'https://en.wikipedia.org/wiki/Time_to_live#DNS_records' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var ttl = 3600, age = 0;

    var mTtl = api.metric({ label: { ar: 'TTL', en: 'TTL' }, unit: 's' });
    var mAge = api.metric({ label: { ar: 'العمر', en: 'Age' }, unit: 's' });
    var mHit = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mQueries = api.metric({ label: { ar: 'استعلامات/يوم', en: 'Queries/day' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var fresh = age < ttl;
      var x0 = 40, x1 = w - 40, y = h * 0.34;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, x0, y, x1 - x0, 28, 4); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1; ctx.stroke();
      var f = Math.min(1, age / Math.max(1, ttl));
      ctx.fillStyle = fresh ? 'rgba(55,214,194,.45)' : 'rgba(239,100,114,.45)';
      ctx.strokeStyle = fresh ? '#37d6c2' : '#ef6472'; ctx.lineWidth = 1.2;
      NET.rr(ctx, x0, y, Math.max(3, (x1 - x0) * f), 28, 4); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('منتهي', 'expired'), x1 - 8, y - 8, { size: 9, align: 'right', color: 'rgba(147,166,192,.85)' });
      NET.text(ctx, api.t('جديد', 'fresh'), x0 + 8, y - 8, { size: 9, color: 'rgba(147,166,192,.85)' });
      NET.text(ctx, fresh ? api.t('الكاش بيرد من غير استعلام', 'the cache answers without a lookup')
        : api.t('السجل انتهى — استعلام جديد', 'expired — a fresh lookup'),
        w / 2, h * 0.62, { size: 11, align: 'center', color: fresh ? '#5bd97a' : '#ef6472' });
      NET.text(ctx, api.t('تغيير العنوان بيظهر بعد', 'an address change appears after') + ' ' +
        (ttl >= 3600 ? (ttl / 3600).toFixed(1) + ' ' + api.t('ساعة', 'h') : ttl + ' s'),
        w / 2, h - 12, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mTtl.set(String(ttl));
      mAge.set(String(age));
      mHit.set(fresh ? api.t('إصابة', 'hit') : api.t('انتهى', 'expired'));
      mQueries.set(Math.round(86400 / Math.max(1, ttl)).toLocaleString('en-US'));
      fld.set([
        { k: 'TTL', v: ttl + ' s' },
        { k: api.t('العمر', 'age'), v: age + ' s' },
        { k: api.t('الحالة', 'state'), v: fresh ? 'fresh' : 'expired' },
        { k: api.t('استعلامات', 'lookups/day'), v: String(Math.round(86400 / Math.max(1, ttl))) }
      ], api.t('السجل', 'record'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'TTL', en: 'TTL' }, min: 60, max: 86400, step: 60, value: ttl,
      format: function (v) { return v >= 3600 ? (v / 3600).toFixed(1) + ' h' : v + ' s'; },
      oninput: function (v) { ttl = v; age = 0; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'مرّ الوقت', en: 'Time passes' },
      onclick: function () { age = Math.min(ttl * 1.2, age + Math.max(60, ttl / 4)); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { age = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TTL هو مقايضة بين الحمل وسرعة التغيير. عشان تنقل خدمة بسرعة، قصّر الـTTL قبلها — مش بعدها.',
      '<b>Takeaway:</b> The TTL trades load against how fast you can change. To move a service quickly, shorten the TTL before the move, not after.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dns-truncation', num: 58, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h10M4 12h7M4 16h5" opacity=".6"/><path d="M16 8v8M20 8v8" opacity=".4"/><path d="M14 12h4" /></svg>',
  title: { ar: 'DNS على UDP عنده سقف 512 بايت', en: 'DNS over UDP has a 512-byte ceiling' },
  subtitle: { ar: 'التقطيع والتحول لـTCP', en: 'Truncation and the fallback to TCP' },
  card: { ar: 'الرد الكبير مش بيدخل في UDP. السيرفر بيبعت رد مختصر بعلامة TC، والعميل يعيد على TCP. عشان كده DNSSEC والتوقيعات بتزيد استخدام TCP.', en: 'A big answer does not fit in UDP. The server sends a short reply with the TC flag set and the client retries over TCP, which is why DNSSEC pushes more traffic to TCP.' },
  fact: {
    ar: 'حجم رسالة DNS على UDP محدود بـ512 بايت (RFC 1035) — وبعدين EDNS(0) (RFC 6891) سمح بحجم أكبر (عادة 1232-4096 بايت). لو الرد أكبر، السيرفر بيحط علم TC (Truncated) ويقصّ الرد، والعميل بيعيد الاستعلام على TCP (منفذ 53). الردود الكبيرة: قوائم MX/TXT الكبيرة، DNSSEC (توقيعات بتضاعف الحجم)، وأي استعلام بيرجع سجلات كتير. حجب TCP/53 بيسبب فشل غامض لبعض النطاقات بس.',
    en: 'A DNS message over UDP was limited to 512 bytes by RFC 1035, and EDNS(0) in RFC 6891 later allowed larger payloads, typically 1232 to 4096 bytes. When the answer is bigger, the server sets the TC, truncated, flag and cuts it, and the client retries over TCP on port 53. Big answers come from long MX and TXT lists, from DNSSEC, whose signatures roughly double the size, and from queries returning many records. Blocking TCP/53 produces a puzzling failure that hits only some domains.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كبّر عدد السجلات لحد ما يتعدّى 512 بايت وشوف علم TC بيتظبّط والتحول لـTCP.',
    en: '<b>Try this:</b> grow the record list past 512 bytes and watch the TC flag set and the retry move to TCP.'
  },
  schematic: true,
  source: { label: 'RFC 1035 §4.2.1 (512 bytes), RFC 6891 (EDNS0), RFC 7766 (DNS over TCP)', url: 'https://en.wikipedia.org/wiki/Domain_Name_System#DNS_over_TCP' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var records = 6, edns = false;

    var mSize = api.metric({ label: { ar: 'حجم الرد', en: 'Answer size' }, unit: 'B' });
    var mLimit = api.metric({ label: { ar: 'الحد', en: 'Limit' }, unit: 'B' });
    var mTc = api.metric({ label: { ar: 'علم TC', en: 'TC flag' }, unit: '' });
    var mProto = api.metric({ label: { ar: 'النقل', en: 'Transport' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var limit = edns ? 4096 : 512;
      var size = 60 + records * 90; // تقدير: 90 بايت لكل سجل
      var truncated = size > limit;

      var x0 = 40, x1 = w - 40, y = h * 0.34;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, x0, y, x1 - x0, 26, 4); ctx.fill();
      var f = Math.min(1, size / Math.max(limit, size));
      ctx.fillStyle = truncated ? 'rgba(239,100,114,.45)' : 'rgba(55,214,194,.45)';
      ctx.strokeStyle = truncated ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1.2;
      NET.rr(ctx, x0, y, Math.max(3, (x1 - x0) * f), 26, 4); ctx.fill(); ctx.stroke();
      // خط الحد
      var lx = x0 + (x1 - x0) * Math.min(1, limit / Math.max(limit, size));
      ctx.save(); ctx.setLineDash([4, 3]); ctx.strokeStyle = 'rgba(247,178,63,.9)';
      ctx.beginPath(); ctx.moveTo(lx, y - 8); ctx.lineTo(lx, y + 34); ctx.stroke(); ctx.restore();
      NET.text(ctx, api.t('الحد', 'limit') + ' ' + limit + ' B', lx + 4, y - 10, { size: 9, color: '#f7b23f' });

      NET.text(ctx, truncated ? api.t('TC=1 → إعادة على TCP', 'TC=1 → retry over TCP') : api.t('رد كامل على UDP', 'full answer over UDP'),
        w / 2, h * 0.66, { size: 11, align: 'center', color: truncated ? '#ef6472' : '#5bd97a' });
      NET.text(ctx, records + ' ' + api.t('سجل', 'records') + ' ≈ ' + size + ' B', w / 2, h - 12,
        { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mSize.set(String(size));
      mLimit.set(String(limit));
      mTc.set(truncated ? '1' : '0');
      mProto.set(truncated ? 'TCP' : 'UDP');
      fld.set([
        { k: api.t('السجلات', 'records'), v: String(records) },
        { k: api.t('الحجم', 'size'), v: size + ' B' },
        { k: 'EDNS(0)', v: edns ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: api.t('النقل', 'transport'), v: truncated ? 'TCP/53' : 'UDP/53' }
      ], api.t('الاستعلام', 'the query'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عدد السجلات', en: 'Records' }, min: 1, max: 40, step: 1, value: records,
      oninput: function (v) { records = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'EDNS(0)', en: 'EDNS(0)' }, value: false,
      onLabel: { ar: '4096 بايت', en: '4096 bytes' }, offLabel: { ar: '512 بايت', en: '512 bytes' },
      onchange: function (v) { edns = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> DNS مش «UDP بس». أي شبكة بتحجب TCP/53 هتفشل في نطاقات معينة بس — وده من أصعب الأعطال تشخيصًا.',
      '<b>Takeaway:</b> DNS is not UDP only. A network that blocks TCP/53 fails on specific domains only, which is one of the hardest faults to diagnose.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dhcp-dora', num: 59, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 16h16"/><path d="M9 8v8M15 16V8" opacity=".5"/><circle cx="12" cy="12" r="1.6"/></svg>',
  title: { ar: 'أربع رسائل عشان تاخد عنوان', en: 'Four messages to get one address' },
  subtitle: { ar: 'تسلسل DORA', en: 'The DORA exchange' },
  card: { ar: 'الجهاز بيصرخ في الشبكة «فيه حد يديّ عنوان؟»، السيرفر يعرض، الجهاز يطلب، السيرفر يأكّد. كله بث لأن الجهاز لسه مفيش عنده عنوان.', en: 'The host shouts for an address, a server offers one, the host requests it, the server confirms. All of it by broadcast, because the host has no address yet.' },
  fact: {
    ar: 'DORA: Discover (بث من 0.0.0.0:68 لـ255.255.255.255:67)، Offer (السيرفر بيعرض عنوان بيفرّغه مؤقتًا)، Request (الجهاز بيطلب العرض ده بالذات — وده كمان بث عشان يبلّغ السيرفرات التانية)، Ack (تأكيد نهائي مع مدة الإيجار وخيارات زي البوابة وDNS). الرسائل بتستخدم منفذ 67 للسيرفر و68 للعميل. لو جهازين عرضوا، الجهاز بيختار واحد والطلب بيبلّغ التاني إنه يفرّغ عرضه.',
    en: 'DORA runs: Discover, broadcast from 0.0.0.0 port 68 to 255.255.255.255 port 67; Offer, where a server offers an address and reserves it briefly; Request, where the client asks for that specific offer, again as a broadcast so other servers release their offers; and Ack, the final confirmation carrying the lease time and options such as gateway and DNS. Servers listen on 67 and clients on 68. When two servers offer, the client picks one and the request tells the other to release.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خطوة خطوة وشوف كل رسالة بث ولا فردية، وإيه اللي فيها.',
    en: '<b>Try this:</b> step through and see which message is broadcast, which is unicast, and what each carries.'
  },
  schematic: true,
  source: { label: 'RFC 2131 (DHCP), RFC 2132 (options)', url: 'https://en.wikipedia.org/wiki/Dynamic_Host_Configuration_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var step = 0;
    var MSGS = [
      { n: 'DISCOVER', from: 'c', cast: true, col: '#37d6c2', note: { ar: 'مين عنده عنوان ليّ؟', en: 'who has an address for me?' } },
      { n: 'OFFER', from: 's', cast: false, col: '#f7b23f', note: { ar: 'خد 192.168.1.57 لمدة 24 ساعة', en: 'take 192.168.1.57 for 24 hours' } },
      { n: 'REQUEST', from: 'c', cast: true, col: '#37d6c2', note: { ar: 'عايز العرض ده بالذات', en: 'I want that offer' } },
      { n: 'ACK', from: 's', cast: false, col: '#5bd97a', note: { ar: 'اتفضل، والبوابة وDNS كذا', en: 'yours, with gateway and DNS' } }
    ];

    var mStep = api.metric({ label: { ar: 'الخطوة', en: 'Step' } });
    var mCast = api.metric({ label: { ar: 'بث', en: 'Broadcast' }, unit: '' });
    var mIp = api.metric({ label: { ar: 'العنوان', en: 'Address' }, unit: '' });
    var mLease = api.metric({ label: { ar: 'الإيجار', en: 'Lease' }, unit: 'h' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var xc = w * 0.20, xs = w * 0.80, y0 = 32, y1 = h - 30;
      NET.dev(ctx, xc, y0, 'host', { r: 13, color: '#37d6c2', label: api.t('عميل', 'client') });
      NET.dev(ctx, xs, y0, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر DHCP', 'DHCP server') });
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xc, y0 + 20); ctx.lineTo(xc, y1); ctx.moveTo(xs, y0 + 20); ctx.lineTo(xs, y1); ctx.stroke();

      MSGS.forEach(function (m, i) {
        if (i >= step) return;
        var y = y0 + 40 + i * ((y1 - y0 - 50) / 4);
        var fromX = m.from === 'c' ? xc : xs, toX = m.from === 'c' ? xs : xc;
        NET.arrow(ctx, fromX + (m.from === 'c' ? 6 : -6), y, toX + (m.from === 'c' ? -6 : 6), y, { color: m.col, width: 2 });
        NET.text(ctx, m.n + (m.cast ? ' ' + api.t('(بث)', '(broadcast)') : ''), (xc + xs) / 2, y - 7,
          { size: 10, align: 'center', color: m.col, mono: true });
        NET.text(ctx, api.pick(m.note), (xc + xs) / 2, y + 14, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)' });
      });

      mStep.set(String(step));
      mCast.set(step > 0 ? (MSGS[step - 1].cast ? api.t('نعم', 'yes') : api.t('لأ', 'no')) : '—');
      mIp.set(step >= 2 ? '192.168.1.57' : '—');
      mLease.set(step >= 4 ? '24' : '—');
      fld.set([
        { k: api.t('المنافذ', 'ports'), v: '67 server / 68 client' },
        { k: api.t('العنوان', 'yiaddr'), v: step >= 2 ? '192.168.1.57' : '0.0.0.0' },
        { k: api.t('البوابة', 'gateway'), v: step >= 4 ? '192.168.1.1' : '—' },
        { k: 'DNS', v: step >= 4 ? '192.168.1.1' : '—' },
        { k: api.t('الإيجار', 'lease'), v: step >= 4 ? '86400 s' : '—' }
      ], api.t('رسالة DHCP', 'DHCP message'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة التالية', en: 'Next message' },
      onclick: function () { step = Math.min(4, step + 1); draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { step = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الجهاز بياخد عنوانه من الشبكة، مش من إعداد محلي. كل ده بث لأن الجهاز لسه مالوش هوية — ولهذا DHCP محتاج حماية، أي حد يقدر يرد.',
      '<b>Takeaway:</b> A host gets its address from the network, not from local configuration, and all of it is broadcast because the host has no identity yet. That is why DHCP needs guarding: anyone can answer.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dhcp-lease', num: 60, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="6" width="16" height="12" rx="2"/><path d="M8 12h8M8 15h5" opacity=".6"/></svg>',
  title: { ar: 'العنوان مستعار، والإيجار بيخلص', en: 'The address is borrowed and the lease expires' },
  subtitle: { ar: 'تجديد الإيجار ونفاد النطاق', en: 'Renewal and scope exhaustion' },
  card: { ar: 'الإيجار بيخلص بعد نص المدة (T1) فبيحاول يجدّد، وبعد 87.5% (T2) بيدوّر على أي سيرفر. لو النطاق خلص، أجهزة جديدة بتفضل بدون عنوان.', en: 'At half the lease (T1) the client tries to renew, at 87.5% (T2) it asks any server. When the scope runs out, new devices simply get nothing.' },
  fact: {
    ar: 'الإيجار الافتراضي 24 ساعة في شبكات كتير. عند T1 (50% = 12 ساعة) العميل بيبعت طلب تجديد لسيرفره الأصلي (unicast). عند T2 (87.5% = 21 ساعة) بيدوّر على أي سيرفر (broadcast) لو الأول مردّش. لو الإيجار خلص تمامًا، بيرجع لـDORA من الأول. النطاق بيتحسب بعدد الأجهزة المتصلة في نفس الوقت مش عدد الأجهزة كلها — ولهذا شبكة فيها 200 جهاز و250 عنوان بتبقى كافية، وشركة فيها 300 موظف بجهازين لكل واحد ممكن تحتاج 600.',
    en: 'The default lease is 24 hours in many networks. At T1, half the lease, the client unicasts a renewal to its original server; at T2, 87.5 percent, it broadcasts to any server if the first did not answer; when the lease runs out entirely it starts over with DORA. A scope is sized by concurrent devices, not total devices, which is why 250 addresses can serve 200 devices, while 300 staff with two devices each may need 600.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> قلّل النطاق لأقل من عدد الأجهزة وشوف مين بيفضل بدون عنوان.',
    en: '<b>Try this:</b> shrink the scope below the device count and see who is left without an address.'
  },
  schematic: true,
  source: { label: 'RFC 2131 §4.4.5 (T1/T2 timers), RFC 2132', url: 'https://en.wikipedia.org/wiki/Dynamic_Host_Configuration_Protocol#DHCP_leasing' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var leaseH = 24, devices = 40, pool = 50, used = 40;

    var mT1 = api.metric({ label: { ar: 'T1', en: 'T1' }, unit: 'h' });
    var mT2 = api.metric({ label: { ar: 'T2', en: 'T2' }, unit: 'h' });
    var mFree = api.metric({ label: { ar: 'متاح', en: 'Free' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var x0 = 40, x1 = w - 40, y = h * 0.32;
      // شريط الإيجار مع علامات T1/T2
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, x0, y, x1 - x0, 26, 4); ctx.fill();
      ctx.fillStyle = 'rgba(55,214,194,.35)'; NET.rr(ctx, x0, y, x1 - x0, 26, 4); ctx.fill();
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1; ctx.stroke();
      [[0.5, 'T1 50%', '#f7b23f'], [0.875, 'T2 87.5%', '#ef6472']].forEach(function (mk) {
        var x = x0 + (x1 - x0) * mk[0];
        ctx.save(); ctx.setLineDash([4, 3]); ctx.strokeStyle = mk[2];
        ctx.beginPath(); ctx.moveTo(x, y - 8); ctx.lineTo(x, y + 34); ctx.stroke(); ctx.restore();
        NET.text(ctx, mk[1], x, y - 12, { size: 9, align: 'center', color: mk[2] });
      });
      NET.text(ctx, api.t('الإيجار', 'lease') + ' ' + leaseH + ' h', x0 + 8, y + 18, { size: 10, color: '#e8f0fa' });

      // النطاق: مربعات لكل عنوان
      var n = Math.min(60, pool), per = Math.ceil(Math.sqrt(n)), size = Math.min(16, (x1 - x0) / per - 3);
      for (var i = 0; i < n; i++) {
        var gx = x0 + (i % per) * (size + 3), gy = h * 0.62 + Math.floor(i / per) * (size + 3);
        var taken = i < used;
        ctx.fillStyle = taken ? 'rgba(55,214,194,.45)' : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = taken ? '#37d6c2' : 'rgba(120,160,200,.35)'; ctx.lineWidth = 1;
        NET.rr(ctx, gx, gy, size, size, 2); ctx.fill(); ctx.stroke();
      }
      NET.text(ctx, used + ' / ' + pool + ' ' + api.t('مستخدم', 'in use'), x1, h - 12,
        { size: 10, align: 'right', color: used >= pool ? '#ef6472' : '#37d6c2' });
      if (used >= pool) NET.text(ctx, api.t('النطاق خلص — أجهزة بدون عنوان', 'scope exhausted — devices get nothing'),
        w / 2, h - 12, { size: 10, align: 'center', color: '#ef6472' });

      mT1.set((leaseH * 0.5).toFixed(0));
      mT2.set((leaseH * 0.875).toFixed(1));
      mFree.set(String(Math.max(0, pool - used)));
      mState.set(used >= pool ? api.t('ممتلئ', 'exhausted') : api.t('سليم', 'healthy'));
      fld.set([
        { k: api.t('الإيجار', 'lease'), v: leaseH + ' h' },
        { k: 'T1', v: (leaseH * 0.5).toFixed(1) + ' h' },
        { k: 'T2', v: (leaseH * 0.875).toFixed(1) + ' h' },
        { k: api.t('النطاق', 'pool'), v: pool + ' ' + api.t('عنوان', 'addresses') },
        { k: api.t('مستخدم', 'used'), v: String(used) }
      ], api.t('الإيجار', 'lease'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'مدة الإيجار', en: 'Lease time' }, min: 1, max: 72, step: 1, value: leaseH,
      format: function (v) { return v + ' h'; }, oninput: function (v) { leaseH = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم النطاق', en: 'Pool size' }, min: 10, max: 60, step: 1, value: pool,
      oninput: function (v) { pool = v; used = Math.min(used, pool); draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'أجهزة متصلة', en: 'Devices online' }, min: 5, max: 60, step: 1, value: used,
      oninput: function (v) { used = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الإيجار بيمنع العناوين من إنها تتحجز للأبد. والمؤقتان T1 وT2 هما اللي بيخلّوا التجديد يحصل قبل ما العنوان يضيع فعلًا.',
      '<b>Takeaway:</b> Leasing stops addresses being reserved forever, and the T1 and T2 timers are what make renewal happen before the address is actually lost.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'http-basics', num: 61, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h10M4 17h13"/></svg>',
  title: { ar: 'HTTP: طلب نصي ورد نصي', en: 'HTTP: a text request and a text reply' },
  subtitle: { ar: 'الطلبات والحالات', en: 'Methods and status codes' },
  card: { ar: 'الطلب سطر واحد وترويسات، والرد سطر حالة وترويسات وجسم. مفيش حالة محفوظة — كل طلب قصة لوحده.', en: 'A request is one line and headers; a reply is a status line, headers and a body. Nothing is remembered between requests.' },
  fact: {
    ar: 'طلب HTTP/1.1: METHOD /path HTTP/1.1 + ترويسات (Host إجباري، User-Agent، Accept، Cookie) + جسم اختياري. الرد: HTTP/1.1 200 OK + ترويسات (Content-Type، Content-Length، Cache-Control) + الجسم. الطرق: GET (اقرأ)، POST (أنشئ)، PUT (استبدل)، PATCH (عدّل)، DELETE (احذف)، HEAD (ترويسات بس). الحالات: 2xx نجاح، 3xx تحويل، 4xx خطأ من العميل (404 مش موجود، 401 غير مصادق، 403 ممنوع)، 5xx خطأ من السيرفر.',
    en: 'An HTTP/1.1 request is a method, a path and the version, then headers such as Host, which is mandatory, User-Agent, Accept and Cookie, then an optional body. The reply is a status line, headers such as Content-Type, Content-Length and Cache-Control, and a body. Methods: GET reads, POST creates, PUT replaces, PATCH updates, DELETE removes, HEAD returns headers only. Status classes: 2xx success, 3xx redirection, 4xx the client erred with 404 missing, 401 unauthenticated and 403 forbidden, and 5xx the server failed.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل الطريقة وشوف السيرفر بيرد بإيه — واقرأ الحالة قبل الجسم.',
    en: '<b>Try this:</b> change the method and watch the status change; read the status before the body.'
  },
  schematic: true,
  source: { label: 'RFC 9110 (HTTP semantics), RFC 9112 (HTTP/1.1)', url: 'https://en.wikipedia.org/wiki/HTTP' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var method = 'GET', path = '/index.html';

    var mStatus = api.metric({ label: { ar: 'الحالة', en: 'Status' }, unit: '' });
    var mBody = api.metric({ label: { ar: 'الجسم', en: 'Body' }, unit: 'B' });
    var mReq = api.metric({ label: { ar: 'الطلب', en: 'Request' }, unit: '' });
    var mHdr = api.metric({ label: { ar: 'ترويسات', en: 'Headers' } });
    var fld = api.fields();

    function resp() {
      if (method === 'GET') return { code: '200 OK', body: 5120, hdr: 6 };
      if (method === 'HEAD') return { code: '200 OK', body: 0, hdr: 6 };
      if (method === 'POST') return { code: '201 Created', body: 128, hdr: 5 };
      if (method === 'DELETE') return { code: '204 No Content', body: 0, hdr: 3 };
      if (method === 'PUT') return { code: '200 OK', body: 64, hdr: 4 };
      return { code: '405 Method Not Allowed', body: 0, hdr: 3 };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var r = resp();
      var req = method + ' ' + path + ' HTTP/1.1';
      var lines = [req, 'Host: example.com', 'User-Agent: Mozilla/5.0', 'Accept: text/html'];
      var res = ['HTTP/1.1 ' + r.code, 'Content-Type: text/html', 'Content-Length: ' + r.body, 'Cache-Control: max-age=3600'];

      NET.text(ctx, api.t('الطلب', 'request'), 24, 22, { size: 10, color: '#37d6c2' });
      lines.forEach(function (L, i) {
        NET.text(ctx, L, 24, 42 + i * 16, { size: 9.5, color: i === 0 ? '#37d6c2' : 'rgba(200,215,235,.85)', mono: true });
      });
      NET.text(ctx, api.t('الرد', 'response'), w / 2 + 10, 22, { size: 10, color: '#f7b23f' });
      res.forEach(function (L, i) {
        NET.text(ctx, L, w / 2 + 10, 42 + i * 16, { size: 9.5, color: i === 0 ? '#f7b23f' : 'rgba(200,215,235,.85)', mono: true });
      });

      // جسم الرد كمربع
      var by = h * 0.66;
      ctx.fillStyle = 'rgba(91,217,122,.20)'; ctx.strokeStyle = '#5bd97a'; ctx.lineWidth = 1.2;
      NET.rr(ctx, w / 2 + 10, by, w / 2 - 34, 30, 4); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('الجسم', 'body') + ' ' + r.body + ' B', w / 2 + 20, by + 19, { size: 10, color: '#5bd97a' });

      mStatus.set(r.code);
      mBody.set(String(r.body));
      mReq.set(req);
      mHdr.set(String(r.hdr));
      fld.set([
        { k: api.t('الطلب', 'request'), v: req },
        { k: 'Host', v: 'example.com' },
        { k: api.t('الحالة', 'status'), v: r.code },
        { k: 'Content-Length', v: String(r.body) }
      ], api.t('الرسالة', 'the message'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الطريقة', en: 'Method' },
      options: [{ value: 'GET', label: 'GET' }, { value: 'POST', label: 'POST' }, { value: 'PUT', label: 'PUT' }, { value: 'DELETE', label: 'DELETE' }, { value: 'HEAD', label: 'HEAD' }],
      value: 'GET', onchange: function (v) { method = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'المسار', en: 'Path' },
      options: [{ value: '/index.html', label: '/index.html' }, { value: '/api/items', label: '/api/items' }, { value: '/missing', label: '/missing' }],
      value: '/index.html', onchange: function (v) { path = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> HTTP بسيط لأنه نص. الحالة هي اللي بتقول النتيجة، والجسم ممكن يكون فاضي — ولهذا 204 مش خطأ.',
      '<b>Takeaway:</b> HTTP is simple because it is text. The status says what happened and the body may be empty, which is why 204 is not an error.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'http2-http3', num: 62, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 12h16M4 16h16" opacity=".4"/><rect x="4" y="6" width="5" height="4" rx="1"/><rect x="11" y="10" width="5" height="4" rx="1"/><rect x="6" y="14" width="5" height="4" rx="1"/></svg>',
  title: { ar: 'تلاتة في واحد ولا واحد ورا التاني', en: 'Three at once, or one after another' },
  subtitle: { ar: 'HTTP/1.1 و2 و3', en: 'HTTP/1.1, 2 and 3' },
  card: { ar: 'HTTP/1.1 بيخدم طلب واحد في الاتصال، و2 بيمكّن طلبات كتير على اتصال واحد، و3 بيشيل مشكلة رأس الطابور خالص.', en: 'HTTP/1.1 serves one request per connection, HTTP/2 multiplexes many over one, and HTTP/3 removes head-of-line blocking entirely.' },
  fact: {
    ar: 'HTTP/1.1: اتصال لكل طلب أو اتصال متسلسل — والمتصفح بيفتح 6 اتصالات لكل نطاق. HTTP/2: تدفقات متعددة على اتصال TCP واحد، بترميز ثنائي وضغط ترويسات (HPACK)، لكن ضياع حزمة واحدة بيوقف كل التدفقات (رأس الطابور في TCP). HTTP/3: نفس فكرة 2 لكن فوق QUIC/UDP، فكل تدفق مستقل فعلًا. النتيجة العملية: 3 أسرع على الشبكات اللي فيها فقد (موبايل)، و2 كفاية على شبكات نظيفة.',
    en: 'HTTP/1.1 uses a connection per request or a serialised one, and browsers open six connections per host to compensate. HTTP/2 multiplexes streams over a single TCP connection with binary framing and header compression, but one lost packet stalls every stream, which is TCP head-of-line blocking. HTTP/3 is the same idea over QUIC on UDP, where each stream really is independent. In practice HTTP/3 wins on lossy mobile networks and HTTP/2 is enough on clean ones.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل «ضياع حزمة» وشوف HTTP/2 بيتوقف كله و3 بيكمّل.',
    en: '<b>Try this:</b> introduce a lost packet and watch HTTP/2 stall while HTTP/3 keeps going.'
  },
  schematic: true,
  source: { label: 'RFC 9113 (HTTP/2), RFC 9114 (HTTP/3), RFC 7541 (HPACK)', url: 'https://en.wikipedia.org/wiki/HTTP/3' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var ver = 'h2', loss = false;

    var mStreams = api.metric({ label: { ar: 'تدفقات', en: 'Streams' } });
    var mBlock = api.metric({ label: { ar: 'حجب', en: 'Blocked' }, unit: '' });
    var mConn = api.metric({ label: { ar: 'اتصالات', en: 'Connections' } });
    var mHdr = api.metric({ label: { ar: 'ترويسات', en: 'Header enc' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.30, x0 = 60, x1 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('متصفح', 'browser') });
      NET.dev(ctx, x1, y, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });

      if (ver === 'h1') {
        for (var i = 0; i < 3; i++) NET.link(ctx, x0 + 16, y + (i - 1) * 12, x1 - 16, y + (i - 1) * 12, { color: 'rgba(120,160,200,.4)' });
        NET.text(ctx, api.t('3 اتصالات منفصلة', 'three separate connections'), w / 2, y - 26, { size: 10, align: 'center', color: '#ef6472' });
      } else {
        NET.link(ctx, x0 + 16, y, x1 - 16, y, { color: 'rgba(120,160,200,.5)', width: 2 });
        for (var k = 0; k < 3; k++) {
          var blocked = loss && ver === 'h2' && k > 0;
          NET.pkt(ctx, w * 0.5, y - 18 + k * 16, api.t('تدفق', 'stream') + ' ' + (k + 1),
            { color: blocked ? '#ef6472' : '#37d6c2', w: 68, h: 14 });
        }
      }

      NET.text(ctx, ver === 'h1' ? 'HTTP/1.1' : ver === 'h2' ? 'HTTP/2 · TCP' : 'HTTP/3 · QUIC',
        w / 2, h - 12, { size: 11, align: 'center', color: '#e8f0fa' });
      if (loss) NET.text(ctx, api.t('ضياع حزمة في التدفق 1', 'packet lost in stream 1'), w / 2, h - 32,
        { size: 9.5, align: 'center', color: '#ef6472' });

      mStreams.set(ver === 'h1' ? '1' : '3');
      mBlock.set(loss && ver === 'h2' ? api.t('كلها', 'all') : api.t('لأ', 'no'));
      mConn.set(ver === 'h1' ? '3' : '1');
      mHdr.set(ver === 'h1' ? api.t('نص', 'text') : 'HPACK/QPACK');
      fld.set([
        { k: api.t('الإصدار', 'version'), v: ver === 'h1' ? 'HTTP/1.1' : ver === 'h2' ? 'HTTP/2' : 'HTTP/3' },
        { k: api.t('الأساس', 'transport'), v: ver === 'h3' ? 'QUIC/UDP' : 'TCP' },
        { k: api.t('التدفقات', 'streams'), v: ver === 'h1' ? '1' : 'many' },
        { k: api.t('ضغط الترويسات', 'header compression'), v: ver === 'h1' ? api.t('لا', 'no') : 'yes' }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الإصدار', en: 'Version' },
      options: [{ value: 'h1', label: 'HTTP/1.1' }, { value: 'h2', label: 'HTTP/2' }, { value: 'h3', label: 'HTTP/3' }],
      value: 'h2', onchange: function (v) { ver = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'ضياع حزمة', en: 'Packet loss' }, value: false,
      onLabel: { ar: 'فيه', en: 'yes' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { loss = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المشكلة مش عدد الطلبات، المشكلة إن TCP بيحافظ على الترتيب. HTTP/3 حلّها بانقله فوق QUIC، ولهذا هو الأسرع على الشبكات اللي فيها فقد.',
      '<b>Takeaway:</b> The problem is not the number of requests, it is that TCP preserves order. HTTP/3 fixed it by moving to QUIC, which is why it wins on lossy networks.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'tls-handshake', num: 63, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="5" y="10" width="14" height="9" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  title: { ar: 'إزاي اتصال مشفّر بيبدأ', en: 'How an encrypted connection begins' },
  subtitle: { ar: 'مصافحة TLS', en: 'The TLS handshake' },
  card: { ar: 'الاتنين بيتفقوا على خوارزميات، السيرفر يثبت هويته بشهادة، وبعدين يشتقّوا مفتاح مشترك — وكل اللي بعده مشفّر.', en: 'Both sides agree on algorithms, the server proves its identity with a certificate, then they derive a shared key and everything after is encrypted.' },
  fact: {
    ar: 'TLS 1.3 (RFC 8446): (1) ClientHello فيه الخوارزميات المقترحة ومفتاح Diffie-Hellman للعميل. (2) ServerHello فيه اختيار الخوارزمية ومفتاح السيرفر، ومعاه الشهادة والتوقيع. (3) الاتنين بيحسبوا نفس المفتاح السري من تبادل DH (اللي على السلك مش المفتاح). (4) Finished — وكل حاجة بعد كده مشفّرة. الرحلة كاملة واحدة (1-RTT) بدل اتنين في TLS 1.2، و0-RTT لو الاتصال معروف مسبقًا (مع تحذير إعادة التشغيل).',
    en: 'TLS 1.3 per RFC 8446: the ClientHello carries the proposed algorithms and the client half of a Diffie-Hellman exchange; the ServerHello carries the chosen algorithm, the server half, the certificate and its signature; both compute the same secret from the exchange, which never crosses the wire; and Finished ends the handshake, after which everything is encrypted. That is one round trip, down from two in TLS 1.2, or zero for a resumed connection, with a replay caveat.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار TLS 1.2 وشوف الرحلات بتزيد، وبدّل الشهادة لباطلة وشوف الاتصال بيترفض.',
    en: '<b>Try this:</b> pick TLS 1.2 and watch the round trips grow, then make the certificate invalid and watch the connection refuse.'
  },
  schematic: true,
  source: { label: 'RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 5280 (certificates)', url: 'https://en.wikipedia.org/wiki/Transport_Layer_Security' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var ver = '13', badCert = false, step = 3;

    var mRtt = api.metric({ label: { ar: 'رحلات', en: 'Round trips' } });
    var mKex = api.metric({ label: { ar: 'تبادل المفاتيح', en: 'Key exchange' }, unit: '' });
    var mAuth = api.metric({ label: { ar: 'الهوية', en: 'Identity' }, unit: '' });
    var mState = api.metric({ label: { ar: 'النتيجة', en: 'Result' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var xc = w * 0.22, xs = w * 0.78, y0 = 32, y1 = h - 28;
      NET.dev(ctx, xc, y0, 'host', { r: 13, color: '#37d6c2', label: api.t('عميل', 'client') });
      NET.dev(ctx, xs, y0, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xc, y0 + 20); ctx.lineTo(xc, y1); ctx.moveTo(xs, y0 + 20); ctx.lineTo(xs, y1); ctx.stroke();

      var msgs = ver === '13'
        ? [{ d: 1, t: 'ClientHello + key share' }, { d: -1, t: 'ServerHello + cert + Finished' }, { d: 1, t: 'Finished → ' + api.t('مشفّر', 'encrypted') }]
        : [{ d: 1, t: 'ClientHello' }, { d: -1, t: 'ServerHello + cert' }, { d: 1, t: 'ClientKeyExchange' }, { d: -1, t: 'Finished' }, { d: 1, t: 'Finished' }];
      msgs.forEach(function (m, i) {
        var y = y0 + 34 + i * ((y1 - y0 - 44) / msgs.length);
        var f = m.d > 0 ? xc : xs, t = m.d > 0 ? xs : xc;
        NET.arrow(ctx, f + (m.d > 0 ? 6 : -6), y, t + (m.d > 0 ? -6 : 6), y, { color: i === 1 && badCert ? '#ef6472' : '#9a8cf8', width: 2 });
        NET.text(ctx, m.t, (xc + xs) / 2, y - 7, { size: 9.5, align: 'center', color: 'rgba(200,215,235,.9)', mono: true });
      });

      if (badCert) {
        NET.text(ctx, api.t('الشهادة غير صالحة → الاتصال اتقطع', 'certificate invalid → connection refused'), w / 2, h - 10,
          { size: 10.5, align: 'center', color: '#ef6472' });
      } else {
        NET.text(ctx, api.t('قناة مشفّرة', 'encrypted channel'), w / 2, h - 10, { size: 10.5, align: 'center', color: '#5bd97a' });
      }

      mRtt.set(ver === '13' ? '1' : '2');
      mKex.set(ver === '13' ? 'X25519' : 'ECDHE');
      mAuth.set(badCert ? api.t('فشل', 'failed') : api.t('تم', 'ok'));
      mState.set(badCert ? api.t('مرفوض', 'refused') : api.t('آمن', 'secure'));
      fld.set([
        { k: api.t('الإصدار', 'version'), v: ver === '13' ? 'TLS 1.3' : 'TLS 1.2' },
        { k: api.t('التبادل', 'key exchange'), v: ver === '13' ? 'X25519' : 'ECDHE' },
        { k: api.t('التشفير', 'cipher'), v: 'AES-128-GCM' },
        { k: api.t('الشهادة', 'certificate'), v: badCert ? api.t('منتهية', 'expired') : api.t('صحيحة', 'valid') }
      ], api.t('المصافحة', 'handshake'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الإصدار', en: 'Version' },
      options: [{ value: '13', label: 'TLS 1.3' }, { value: '12', label: 'TLS 1.2' }],
      value: '13', onchange: function (v) { ver = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'الشهادة', en: 'Certificate' }, value: false,
      onLabel: { ar: 'باطلة', en: 'invalid' }, offLabel: { ar: 'صحيحة', en: 'valid' },
      onchange: function (v) { badCert = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> TLS بيحلّ تلات مشاكل: السرية (تشفير)، السلامة (توقيع)، والهوية (شهادة). لو الشهادة فشلت، الاتنين التانيين ملهمش قيمة.',
      '<b>Takeaway:</b> TLS solves three problems: confidentiality through encryption, integrity through signing, and identity through the certificate. If the certificate fails, the other two are worth nothing.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'certificates', num: 64, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="12" rx="2"/><path d="M8 8h8M8 11h5" opacity=".6"/><circle cx="16" cy="17" r="3"/><path d="M14.5 19.5L14 22l2-1 2 1-.5-2.5"/></svg>',
  title: { ar: 'الشهادة سلسلة ثقة مش ملف سحري', en: 'A certificate is a chain of trust, not a magic file' },
  subtitle: { ar: 'سلسلة الشهادات', en: 'The chain of trust' },
  card: { ar: 'المتصفح بيثق في جذور قليلة مثبّتة عنده. الشهادة بتيجي موقّعة من وسيط، والوسيط من الجذر — ولو أي حلقة فشلت، التحذير بيظهر.', en: 'The browser trusts a few installed roots. The certificate is signed by an intermediate, the intermediate by a root, and if any link fails you get the warning.' },
  fact: {
    ar: 'سلسلة الشهادات: شهادة السيرفر (example.com) موقّعة من وسيط (Let\'s Encrypt R3)، والوسيط موقّع من جذر (ISRG Root X1) المثبّت في نظامك. التحقق بيشمل: التوقيع، صلاحية التاريخ، مطابقة الاسم (Subject Alternative Name)، وعدم الإلغاء (CRL/OCSP). شهادات Let\'s Encrypt صالحة 90 يوم (ومع 2026 بقت أقصر)، ولهذا التجديد التلقائي إجباري. شهادة موقّعة ذاتيًا بتفشل لأن مفيش جذر يثق فيها.',
    en: 'The chain: the server certificate for example.com is signed by an intermediate such as Let\'s Encrypt R3, which is signed by a root such as ISRG Root X1 that is installed in your system. Verification checks the signature, the validity dates, the name in the subject alternative names, and revocation through CRL or OCSP. Let\'s Encrypt certificates last 90 days, and are getting shorter, which is why renewal must be automatic. A self-signed certificate fails because nothing in the trust store vouches for it.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي الشهادة منتهية أو الاسم غلط وشوف المتصفح بيرفض — الرسالة بتقول السبب.',
    en: '<b>Try this:</b> expire the certificate or change the name and the browser refuses, with the reason in the message.'
  },
  schematic: true,
  source: { label: 'RFC 5280 (X.509), CA/Browser Forum baseline requirements', url: 'https://en.wikipedia.org/wiki/Public_key_certificate' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var problem = 'none';

    var mChain = api.metric({ label: { ar: 'السلسلة', en: 'Chain' }, unit: '' });
    var mCheck = api.metric({ label: { ar: 'التحقق', en: 'Verify' }, unit: '' });
    var mDays = api.metric({ label: { ar: 'الصلاحية', en: 'Valid for' }, unit: 'd' });
    var mTrust = api.metric({ label: { ar: 'الثقة', en: 'Trusted' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var chain = [
        { n: 'example.com', by: "Let's Encrypt R3", c: '#37d6c2' },
        { n: "Let's Encrypt R3", by: 'ISRG Root X1', c: '#4aa8e0' },
        { n: 'ISRG Root X1', by: api.t('مثبّت في النظام', 'installed in the OS'), c: '#f7b23f' }
      ];
      var y0 = 34;
      chain.forEach(function (L, i) {
        var y = y0 + i * 44;
        var bad = (problem === 'expired' && i === 0) || (problem === 'self' && i === 0) || (problem === 'name' && i === 0);
        ctx.fillStyle = bad ? 'rgba(239,100,114,.22)' : L.c + '22';
        ctx.strokeStyle = bad ? '#ef6472' : L.c; ctx.lineWidth = bad ? 1.8 : 1.2;
        NET.rr(ctx, 24, y, w - 48, 32, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, L.n, 34, y + 21, { size: 10.5, color: bad ? '#ef6472' : L.c, mono: true });
        NET.text(ctx, api.t('موقّعة من', 'signed by') + ' ' + L.by, w - 34, y + 21,
          { size: 9.5, align: 'right', color: 'rgba(147,166,192,.9)' });
        if (i < chain.length - 1) NET.arrow(ctx, w / 2, y + 33, w / 2, y + 43, { color: 'rgba(120,160,200,.5)', head: 5 });
      });

      var ok = problem === 'none';
      NET.text(ctx, ok ? api.t('الثقة مكتملة', 'the chain is complete') : api.t('السلسلة مكسورة: ' + problem, 'chain broken: ' + problem),
        w / 2, h - 12, { size: 10.5, align: 'center', color: ok ? '#5bd97a' : '#ef6472' });

      mChain.set('3');
      mCheck.set(ok ? api.t('نجح', 'pass') : api.t('فشل', 'fail'));
      mDays.set(problem === 'expired' ? '-3' : '90');
      mTrust.set(ok ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      fld.set([
        { k: 'subject', v: problem === 'name' ? 'other.com' : 'example.com' },
        { k: 'issuer', v: problem === 'self' ? 'example.com' : "Let's Encrypt R3" },
        { k: 'valid to', v: problem === 'expired' ? api.t('منتهية', 'expired') : '2026-03-26' },
        { k: 'SAN', v: 'example.com, www.example.com' }
      ], api.t('الشهادة', 'the certificate'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'مشكلة الشهادة', en: 'Certificate problem' },
      options: [
        { value: 'none', label: api.t('سليمة', 'fine') },
        { value: 'expired', label: api.t('منتهية', 'expired') },
        { value: 'name', label: api.t('اسم غلط', 'wrong name') },
        { value: 'self', label: api.t('ذاتية', 'self-signed') }
      ],
      value: 'none', onchange: function (v) { problem = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الثقة مش في الشهادة نفسها، في السلسلة. عشان كده شهادة موقّعة ذاتيًا «صحيحة تقنيًا» ومرفوضة عمليًا.',
      '<b>Takeaway:</b> The trust is not in the certificate, it is in the chain. That is why a self-signed certificate is technically valid and practically refused.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'sym-vs-asym', num: 65, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="12" r="4"/><circle cx="16" cy="12" r="4" opacity=".55"/></svg>',
  title: { ar: 'ليه مش بنشفّر كل حاجة بالمفتاح العام؟', en: 'Why not encrypt everything with the public key?' },
  subtitle: { ar: 'المتماثل مقابل غير المتماثل', en: 'Symmetric vs asymmetric' },
  card: { ar: 'المفتاح العام بيحلّ مشكلة توزيع المفتاح، بس بطيء جدًا. عشان كده بيستخدم مرة واحدة عشان يتفقوا على مفتاح متماثل سريع.', en: 'Public-key crypto solves key distribution but is very slow, so it is used once to agree on a fast symmetric key.' },
  fact: {
    ar: 'التشفير غير المتماثل (RSA/ECDSA/ECDH) بطيء: RSA-2048 أبطأ من AES بمئات المرات في التشفير الفعلي، والتوقيع أغلى. التشفير المتماثل (AES-GCM، ChaCha20) سريع جدًا وبيشفّر جيجابايت في الثانية. عشان كده TLS بيستخدم غير المتماثل في المصافحة بس (توقيع الشهادة + تبادل مفتاح)، وبعدها مفتاح متماثل لكل البيانات. ملاحظة: ECDH (منحنى إهليلجي) أسرع بكتير من RSA لنفس الأمان — 256 بت ECDH ≈ 3072 بت RSA.',
    en: 'Asymmetric cryptography is slow: RSA-2048 is hundreds of times slower than AES for bulk encryption, and signing is costlier still. Symmetric ciphers such as AES-GCM and ChaCha20 push gigabytes per second. That is why TLS uses asymmetric operations only in the handshake, for the certificate signature and the key exchange, and then a symmetric key for all the data. Elliptic-curve Diffie-Hellman is far faster than RSA at the same strength: a 256-bit curve matches about 3072-bit RSA.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار «كل حاجة بالمفتاح العام» وشوف الزمن بينفجر — نفس الملف، مئات المرات أبطأ.',
    en: '<b>Try this:</b> pick "encrypt everything with the public key" and the time explodes: same file, hundreds of times slower.'
  },
  schematic: true,
  source: { label: 'RFC 8446, NIST SP 800-57 (key sizes), RFC 8017 (RSA)', url: 'https://en.wikipedia.org/wiki/Public-key_cryptography' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var mode = 'hybrid', sizeMB = 10;

    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 's' });
    var mKey = api.metric({ label: { ar: 'المفتاح', en: 'Key' }, unit: '' });
    var mOps = api.metric({ label: { ar: 'عمليات', en: 'Ops' }, unit: '' });
    var mSafe = api.metric({ label: { ar: 'الأمان', en: 'Security' }, unit: '' });
    var fld = api.fields();

    function calc() {
      var bytes = sizeMB * 1024 * 1024;
      // تقدير: AES-GCM ~1 GB/s، RSA-2048 ~0.3 MB/s
      var aes = bytes / 1e9;
      var rsa = bytes / 0.3e6;
      if (mode === 'sym') return { t: aes, key: 'AES-256', ops: 1, note: api.t('مفتاح واحد مشترك', 'one shared key') };
      if (mode === 'asym') return { t: rsa, key: 'RSA-2048', ops: Math.ceil(bytes / 245), note: api.t('تشفير لكل بلوك', 'block by block') };
      return { t: aes + 0.002, key: 'ECDHE → AES-256', ops: 2, note: api.t('تبادل مرة، تشفير سريع', 'exchange once, fast cipher') };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var maxT = Math.max(calc().t, 0.001);
      var y = h * 0.34;
      // شريط زمن لوغاريتمي
      var x0 = 40, x1 = w - 40;
      var f = Math.min(1, Math.log10(Math.max(1e-4, c.t) * 1000) / Math.log10(1e6));
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, x0, y, x1 - x0, 26, 4); ctx.fill();
      ctx.fillStyle = c.t > 1 ? 'rgba(239,100,114,.45)' : 'rgba(55,214,194,.45)';
      ctx.strokeStyle = c.t > 1 ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1.2;
      NET.rr(ctx, x0, y, Math.max(4, (x1 - x0) * Math.max(0.02, f)), 26, 4); ctx.fill(); ctx.stroke();
      NET.text(ctx, c.t < 1 ? (c.t * 1000).toFixed(1) + ' ms' : c.t.toFixed(1) + ' s', x1 - 8, y - 8,
        { size: 11, align: 'right', color: c.t > 1 ? '#ef6472' : '#37d6c2', mono: true });
      NET.text(ctx, mode === 'hybrid' ? api.t('تبادل مرة + تشفير سريع', 'one exchange, then a fast cipher')
        : mode === 'sym' ? api.t('مفتاح متماثل بس (مشكلة التوزيع)', 'symmetric only (the distribution problem)')
          : api.t('غير متماثل لكل البيانات', 'asymmetric for all data'),
        w / 2, h * 0.66, { size: 10.5, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, api.t('ملف', 'file') + ' ' + sizeMB + ' MB', w / 2, h - 12, { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });

      mTime.set(c.t < 1 ? (c.t * 1000).toFixed(0) + ' ms' : c.t.toFixed(1) + ' s');
      mKey.set(c.key);
      mOps.set(String(c.ops));
      mSafe.set(mode === 'sym' ? api.t('توزيع مشكلة', 'distribution risk') : api.t('قوي', 'strong'));
      fld.set([
        { k: api.t('النمط', 'mode'), v: mode },
        { k: api.t('المفتاح', 'key'), v: c.key },
        { k: api.t('الزمن', 'time'), v: c.t.toFixed(3) + ' s' },
        { k: api.t('ملاحظة', 'note'), v: api.pick(c.note) }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة التشفير', en: 'Encryption' },
      options: [
        { value: 'sym', label: api.t('متماثل بس', 'symmetric') },
        { value: 'hybrid', label: api.t('مختلط (TLS)', 'hybrid (TLS)') },
        { value: 'asym', label: api.t('غير متماثل', 'asymmetric') }
      ],
      value: 'hybrid', onchange: function (v) { mode = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم البيانات', en: 'Data size' }, min: 1, max: 100, step: 1, value: sizeMB,
      format: function (v) { return v + ' MB'; }, oninput: function (v) { sizeMB = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الغير متماثل بيحلّ «إزاي نتفق على مفتاح»، مش «إزاي نشفّر بيانات». المزيج هو الحل: تبادل مرة واحدة، وبعدها مفتاح سريع.',
      '<b>Takeaway:</b> Asymmetric crypto answers "how do we agree on a key", not "how do we encrypt data". The hybrid is the answer: exchange once, then use a fast key.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'forward-secrecy', num: 66, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3v6M12 15v6"/><circle cx="12" cy="12" r="3"/><path d="M6 6l3 3M18 6l-3 3" opacity=".5"/></svg>',
  title: { ar: 'لو المفتاح اتسرق بعد سنة؟', en: 'What if the key is stolen a year later?' },
  subtitle: { ar: 'السرية الأمامية', en: 'Forward secrecy' },
  card: { ar: 'لو المفتاح الخاص للسيرفر اتسرق، الاتصالات القديمة المسجّلة بتتفكّ لو التبادل كان RSA. مع ECDHE، كل اتصال ليه مفتاحه اللي اتولد واتمسح.', en: 'If the server private key leaks, recorded past sessions decrypt when the exchange was RSA. With ECDHE each session had its own key, born and discarded.' },
  fact: {
    ar: 'في تبادل RSA القديم، العميل بيشفّر المفتاح المتماثل بالمفتاح العام للسيرفر. اللي معاه المفتاح الخاص (سيرفر مسروق، أو نسخة من التسجيلات) يقدر يفك كل الاتصالات القديمة. في ECDHE (Diffie-Hellman المؤقت)، كل اتصال بيولّد مفتاحين مؤقتين ويتخلص منهم بعد الاتفاق، فالمفتاح الخاص للسيرفر مش بيفيد في فك الاتصالات القديمة. TLS 1.3 أجبر ECDHE وخلّى RSA key transport ممنوع. ملاحظة: 0-RTT في TLS 1.3 فيه ثغرة إعادة تشغيل لازم تُعالج على مستوى التطبيق.',
    en: 'With the old RSA exchange the client encrypts the symmetric key to the server public key, so whoever holds the private key, whether a stolen server or a recorded transcript, can decrypt every past session. With ECDHE each session generates ephemeral key pairs and discards them after agreeing, so the server private key no longer opens old traffic. TLS 1.3 mandated ECDHE and removed RSA key transport entirely. Note that 0-RTT in TLS 1.3 carries a replay risk the application must handle.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل لـRSA وسرّق المفتاح الخاص — كل الجلسات القديمة بتتفكّ. ارجع لـECDHE وشوف مفيش.',
    en: '<b>Try this:</b> switch to RSA and steal the private key: every recorded session opens. Go back to ECDHE and none do.'
  },
  schematic: true,
  source: { label: 'RFC 8446 §1.2 (forward secrecy), RFC 8446 Appendix E.1 (0-RTT)', url: 'https://en.wikipedia.org/wiki/Forward_secrecy' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var mode = 'ecdhe', stolen = false;

    var mOld = api.metric({ label: { ar: 'جلسات مكشوفة', en: 'Exposed sessions' } });
    var mKey = api.metric({ label: { ar: 'المفتاح', en: 'Exchange' }, unit: '' });
    var mRisk = api.metric({ label: { ar: 'الخطر', en: 'Risk' }, unit: '' });
    var mReplay = api.metric({ label: { ar: 'إعادة تشغيل', en: 'Replay' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var sessions = 6;
      var exposed = mode === 'rsa' && stolen ? sessions : 0;
      var y = h * 0.30;
      NET.text(ctx, api.t('جلسات مسجّلة', 'recorded sessions'), 30, y - 14, { size: 10, color: 'rgba(147,166,192,.9)' });
      for (var i = 0; i < sessions; i++) {
        var x = 30 + i * ((w - 60) / sessions);
        var bad = i < exposed;
        ctx.fillStyle = bad ? 'rgba(239,100,114,.35)' : 'rgba(55,214,194,.28)';
        ctx.strokeStyle = bad ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1.2;
        NET.rr(ctx, x + 2, y, (w - 60) / sessions - 6, 34, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, '#' + (i + 1), x + ((w - 60) / sessions) / 2, y + 22, { size: 9, align: 'center', color: bad ? '#ef6472' : '#37d6c2' });
      }

      NET.text(ctx, mode === 'rsa'
        ? api.t('RSA: المفتاح المتماثل مشفّر بالمفتاح العام', 'RSA: the session key is wrapped with the public key')
        : api.t('ECDHE: مفتاح مؤقت لكل جلسة، بيتمسح بعدها', 'ECDHE: an ephemeral key per session, discarded after'),
        w / 2, h * 0.60, { size: 10.5, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, stolen ? (exposed ? api.t('المفتاح الخاص اتسرق → الجلسات اتكشفت', 'private key stolen → sessions exposed')
        : api.t('المفتاح الخاص اتسرق → مفيش فايدة', 'private key stolen → useless'))
        : api.t('مفيش تسريب', 'no leak'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: exposed ? '#ef6472' : '#5bd97a' });

      mOld.set(String(exposed));
      mKey.set(mode === 'rsa' ? 'RSA' : 'ECDHE');
      mRisk.set(exposed ? api.t('كل القديم', 'all past') : api.t('محدود', 'limited'));
      mReplay.set(mode === 'ecdhe' ? api.t('0-RTT يحتاج حماية', '0-RTT needs care') : '—');
      fld.set([
        { k: api.t('التبادل', 'exchange'), v: mode === 'rsa' ? 'RSA key transport' : 'ECDHE' },
        { k: api.t('المفتاح الخاص', 'private key'), v: stolen ? api.t('مسروق', 'stolen') : api.t('سليم', 'safe') },
        { k: api.t('جلسات مكشوفة', 'exposed'), v: String(exposed) }
      ], api.t('الوضع', 'state'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'تبادل المفاتيح', en: 'Key exchange' },
      options: [{ value: 'ecdhe', label: 'ECDHE' }, { value: 'rsa', label: 'RSA' }],
      value: 'ecdhe', onchange: function (v) { mode = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'تسريب المفتاح الخاص', en: 'Private key leaked' }, value: false,
      onLabel: { ar: 'اتسرق', en: 'stolen' }, offLabel: { ar: 'سليم', en: 'safe' },
      onchange: function (v) { stolen = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرية الأمامية معناها إن مفتاح النهاردة مش بيفتح كلام إمبارح. عشان كده TLS 1.3 منع RSA key transport بالكامل.',
      '<b>Takeaway:</b> Forward secrecy means today\'s key does not open yesterday\'s traffic, which is why TLS 1.3 removed RSA key transport altogether.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'load-balancer', num: 67, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h5"/><path d="M9 12l4-6h7M9 12l4 6h7"/></svg>',
  title: { ar: 'مين ياخد الطلب الجاي؟', en: 'Who takes the next request?' },
  subtitle: { ar: 'خوارزميات موازنة الحمل', en: 'Load-balancing algorithms' },
  card: { ar: 'الدور (round robin) بيقسّم بالتساوي، وأقل الاتصالات بيدّي للفاضي، والهاش بيثبّت العميل على سيرفر — وده اللي بيكسر الجلسات.', en: 'Round robin splits evenly, least connections feeds the idle server, and hashing pins a client to one server, which is what breaks sessions.' },
  fact: {
    ar: 'الخوارزميات الشائعة: Round robin (بالتناوب)، Weighted round robin (أوزان للسيرفرات المختلفة)، Least connections (الأقل اتصالات نشطة)، Least response time، IP hash (نفس العميل لنفس السيرفر — مفيد للجلسات ومضرّ بالتوازن)، وConsistent hashing للكاش. فحص الصحة (health check) بيشيل السيرفرات الميتة من الدور. المشكلة: الجلسات المخزّنة محليًا بتضيع لما الطلب يروح لسيرفر تاني — الحل sticky sessions أو تخزين مشترك (Redis).',
    en: 'Common algorithms: round robin, weighted round robin for unequal servers, least connections, least response time, IP hash which pins a client to one server and helps sessions while hurting balance, and consistent hashing for caches. Health checks remove dead servers from rotation. The classic problem is that locally stored sessions vanish when a request lands elsewhere, which is why teams use sticky sessions or shared storage such as Redis.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار IP hash وشوف التوزيع بيبقى غير متساوي — الثبات بيتكالس بالتوازن.',
    en: '<b>Try this:</b> pick IP hash and the distribution stops being even: stickiness is paid for with balance.'
  },
  schematic: true,
  source: { label: 'RFC 7230 (proxies), Kurose & Ross §2.2.5', url: 'https://en.wikipedia.org/wiki/Load_balancing_(computing)' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var algo = 'rr', servers = 3, weights = [1, 1, 1];
    var counts = [0, 0, 0], last = 0;

    var mEven = api.metric({ label: { ar: 'العدالة', en: 'Evenness' }, unit: '%' });
    var mSticky = api.metric({ label: { ar: 'ثبات', en: 'Sticky' }, unit: '' });
    var mPick = api.metric({ label: { ar: 'آخر سيرفر', en: 'Last pick' }, unit: '' });
    var mTotal = api.metric({ label: { ar: 'طلبات', en: 'Requests' } });
    var fld = api.fields();

    function pick() {
      if (algo === 'rr') { last = (last + 1) % servers; }
      else if (algo === 'lc') { var m = Math.min.apply(null, counts); last = counts.indexOf(m); }
      else { last = 0; } // IP hash: عميل واحد → سيرفر واحد
      counts[last]++;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var total = counts.reduce(function (a, b) { return a + b; }, 0) || 1;
      var lx = w * 0.16, y0 = h * 0.30;
      NET.dev(ctx, lx, h * 0.5, 'cloud', { r: 18, color: '#37d6c2', label: api.t('الموازن', 'balancer') });

      for (var i = 0; i < servers; i++) {
        var x = w * 0.52 + i * ((w * 0.40) / Math.max(1, servers - 1));
        var share = counts[i] / total;
        NET.link(ctx, lx + 20, h * 0.5, x - 16, y0 + 30, { color: i === last ? 'rgba(247,178,63,.9)' : 'rgba(120,160,200,.35)', width: i === last ? 2.4 : 1.3 });
        NET.dev(ctx, x, y0 + 30, 'server', { r: 13, color: '#f7b23f', label: 'S' + (i + 1) });
        // شريط الحصة
        ctx.fillStyle = 'rgba(12,22,36,.9)'; NET.rr(ctx, x - 30, y0 + 70, 60, 12, 3); ctx.fill();
        ctx.fillStyle = 'rgba(247,178,63,.5)';
        NET.rr(ctx, x - 30, y0 + 70, 60 * share, 12, 3); ctx.fill();
        NET.text(ctx, counts[i] + ' (' + (share * 100).toFixed(0) + '%)', x, y0 + 96, { size: 9, align: 'center', color: 'rgba(200,215,235,.9)', mono: true });
      }
      NET.text(ctx, algo === 'rr' ? 'round robin' : algo === 'lc' ? 'least connections' : 'IP hash',
        w / 2, h - 12, { size: 10.5, align: 'center', color: '#e8f0fa' });

      var ideal = 100 / servers;
      var dev = 0;
      for (var k = 0; k < servers; k++) dev += Math.abs(counts[k] / total * 100 - ideal);
      mEven.set((100 - dev / 2).toFixed(0));
      mSticky.set(algo === 'hash' ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      mPick.set('S' + (last + 1));
      mTotal.set(String(total));
      fld.set([
        { k: api.t('الخوارزمية', 'algorithm'), v: algo },
        { k: api.t('السيرفرات', 'servers'), v: String(servers) },
        { k: api.t('التوزيع', 'counts'), v: counts.join(' / ') },
        { k: api.t('ثبات الجلسة', 'sticky'), v: algo === 'hash' ? api.t('نعم', 'yes') : api.t('لأ', 'no') }
      ], api.t('الموازنة', 'balancing'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الخوارزمية', en: 'Algorithm' },
      options: [
        { value: 'rr', label: api.t('بالتناوب', 'Round robin') },
        { value: 'lc', label: api.t('أقل اتصالات', 'Least conn') },
        { value: 'hash', label: api.t('IP hash', 'IP hash') }
      ],
      value: 'rr', onchange: function (v) { algo = v; counts = [0, 0, 0]; last = 0; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد السيرفرات', en: 'Servers' }, min: 2, max: 4, step: 1, value: servers,
      oninput: function (v) { servers = v; counts = [0, 0, 0, 0].slice(0, v); last = 0; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'عشر طلبات', en: 'Ten requests' },
      onclick: function () { for (var i = 0; i < 10; i++) { if (algo === 'rr') last = (last + 1) % servers; else if (algo === 'lc') { var m = Math.min.apply(null, counts); last = counts.indexOf(m); } else last = 0; counts[last]++; } draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true,
      onclick: function () { counts = counts.map(function () { return 0; }); last = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفيش خوارزمية أحسن في كل حاجة: التناوب بيعدّل، والهاش بيثبّت. اللي بيحدد الاختيار هو هل الجلسة مخزّنة على السيرفر ولا لأ.',
      '<b>Takeaway:</b> No algorithm wins everywhere: round robin balances and hashing pins. What decides is whether session state lives on the server.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'cdn-anycast', num: 68, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.2"/><path d="M12 4v4M12 16v4M4 12h4M16 12h4" opacity=".5"/></svg>',
  title: { ar: 'نفس العنوان في مكانين؟ أي كاست', en: 'The same address in two places? Anycast' },
  subtitle: { ar: 'أي كاست وCDN', en: 'Anycast and CDNs' },
  card: { ar: 'أي كاست معناه نفس عنوان IP معلن من مواقع كتير، والتوجيه بيوصل الزائر لأقرب واحد. CDN بيستغل ده ويحط نسخة من المحتوى قريب.', en: 'Anycast means the same IP is announced from many sites and routing delivers each visitor to the nearest one, which is what a CDN exploits.' },
  fact: {
    ar: 'في أي كاست، نفس بادئة IP بتتعلن من مواقع متعددة بـBGP؛ كل راوتر بيختار المسار الأقصر ليه، فالزائر بيوصل للموقع الأقرب جغرافيًا (تقريبًا — التوجيه بيتبع السياسة مش المسافة الفعلية). لو موقع وقع، BGP بيسحب الإعلان والترافيك بيتحوّل تلقائيًا. CDN بيبني عليه: نسخة من المحتوى في كل موقع، وDNS بيوجّه لأقرب PoP. النتيجة: زمن أقل، وحمل أقل على الأصل، ومقاومة لهجمات الحجم (DDoS) لأن الهجوم بيتوزّع.',
    en: 'With anycast the same IP prefix is announced from many sites over BGP; each router picks the shortest path it knows, so a visitor reaches the topologically nearest site, roughly the geographically nearest, since routing follows policy rather than distance. If a site fails, BGP withdraws the announcement and traffic moves by itself. A CDN builds on that: a copy of the content at every site and DNS steering to the closest PoP, which lowers latency, relieves the origin, and absorbs volumetric attacks by spreading them.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك موقع الزائر وشوف بيروح لأني PoP، وبعدين اقفل PoP وشوف التحويل.',
    en: '<b>Try this:</b> move the visitor and watch which PoP serves them, then take that PoP down and watch the shift.'
  },
  schematic: true,
  source: { label: 'RFC 4786 (anycast), RFC 7094 (architectural implications)', url: 'https://en.wikipedia.org/wiki/Anycast' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var dist = 2, pops = ['Cairo', 'Frankfurt', 'Virginia', 'Singapore'];

    var mPop = api.metric({ label: { ar: 'الموقع', en: 'PoP' }, unit: '' });
    var mLat = api.metric({ label: { ar: 'الزمن', en: 'Latency' }, unit: 'ms' });
    var mHops = api.metric({ label: { ar: 'قفزات', en: 'Hops' } });
    var mOrigin = api.metric({ label: { ar: 'حمل الأصل', en: 'Origin load' }, unit: '%' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var cx = w * 0.5, cy = h * 0.52, R = Math.min(w * 0.34, h * 0.34);
      var best = Math.max(0, Math.min(pops.length - 1, Math.round(4 - dist)));
      var lat = [8, 45, 120, 190][best];
      NET.dev(ctx, cx, cy, 'host', { r: 14, color: '#37d6c2', label: api.t('زائر', 'visitor') });
      pops.forEach(function (p, i) {
        var a = -Math.PI / 2 + i * (Math.PI * 2 / pops.length);
        var x = cx + Math.cos(a) * R, y = cy + Math.sin(a) * R;
        var on = i === best;
        NET.link(ctx, cx, cy, x, y, { color: on ? 'rgba(247,178,63,.9)' : 'rgba(120,160,200,.25)', width: on ? 2.4 : 1.1 });
        NET.dev(ctx, x, y, 'server', { r: 12, color: on ? '#f7b23f' : '#6b809b', label: p });
      });
      NET.text(ctx, api.t('نفس IP · 4 مواقع', 'same IP · 4 sites'), w / 2, 22, { size: 10.5, align: 'center', color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, api.t('الزمن', 'latency') + ' ' + lat + ' ms · ' + pops[best], w / 2, h - 12,
        { size: 10.5, align: 'center', color: '#f7b23f' });

      mPop.set(pops[best]);
      mLat.set(String(lat));
      mHops.set(String(best + 2));
      mOrigin.set(best === 0 ? '5' : '2');
      fld.set([
        { k: api.t('الموقع', 'PoP'), v: pops[best] },
        { k: 'IP', v: '203.0.113.10 (anycast)' },
        { k: api.t('الزمن', 'latency'), v: lat + ' ms' },
        { k: api.t('المحتوى', 'content'), v: api.t('من الكاش', 'from cache') }
      ], api.t('التوجيه', 'steering'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'بُعد الزائر', en: 'Visitor distance' }, min: 0, max: 3, step: 1, value: dist,
      format: function (v) { return ['near', 'regional', 'far', 'very far'][v]; },
      oninput: function (v) { dist = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> أي كاست بيحوّل «أقرب» من قرار تطبيق لقرار توجيه. ولهذا الـCDN بيقلّل الزمن بدون ما تغيّر حاجة في موقعك.',
      '<b>Takeaway:</b> Anycast turns "nearest" from an application decision into a routing one, which is why a CDN cuts latency without changing anything on your site.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'proxy', num: 69, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="7" height="8" rx="1.5"/><rect x="14" y="8" width="7" height="8" rx="1.5"/><path d="M10 12h4"/></svg>',
  title: { ar: 'وسيط في النص: مين بيستخدم مين', en: 'A middleman: who is proxying whom' },
  subtitle: { ar: 'وسيط أمامي مقابل عكسي', en: 'Forward vs reverse proxy' },
  card: { ar: 'الوسيط الأمامي بيخدم العميل (يخفيه عن الإنترنت)، والعكسي بيخدم السيرفر (يخفيه عن العملاء). الاتجاه هو الفرق كله.', en: 'A forward proxy serves the client and hides it from the Internet; a reverse proxy serves the server and hides it from clients. Direction is the whole difference.' },
  fact: {
    ar: 'الوسيط الأمامي (forward proxy): العميل بيبعت طلبه للوسيط، والوسيط بيبعته للسيرفر — السيرفر بيشوف عنوان الوسيط. الاستخدام: تجاوز القيود، التخزين المؤقت، الفلترة في الشركات. الوسيط العكسي (reverse proxy): العملاء بيبعتوا للسيرفر، والوسيط بيوزّع على سيرفرات داخلية — العملاء بيشوفوا عنوان الوسيط بس. الاستخدام: موازنة الحمل، TLS termination، التخزين المؤقت، حماية السيرفرات (niginx، HAProxy، Cloudflare).',
    en: 'A forward proxy takes the client\'s request and makes it on the client\'s behalf, so the server sees the proxy address; it is used to bypass restrictions, cache, and filter traffic in companies. A reverse proxy sits in front of servers: clients connect to it and it forwards to internal servers, so clients only ever see the proxy. It is used for load balancing, TLS termination, caching and shielding servers, and it is what nginx, HAProxy and Cloudflare do.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين الأمامي والعكسي وشوف مين بيخفى عن مين.',
    en: '<b>Try this:</b> switch between forward and reverse and watch who becomes invisible to whom.'
  },
  schematic: true,
  source: { label: 'RFC 9110 §7 (proxies), RFC 7239 (Forwarded header)', url: 'https://en.wikipedia.org/wiki/Proxy_server' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var mode = 'reverse';

    var mWho = api.metric({ label: { ar: 'بيخدم', en: 'Serves' }, unit: '' });
    var mHidden = api.metric({ label: { ar: 'المخفي', en: 'Hidden' }, unit: '' });
    var mSees = api.metric({ label: { ar: 'بيرى', en: 'Sees' }, unit: '' });
    var mUse = api.metric({ label: { ar: 'الاستخدام', en: 'Use' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.44;
      var fwd = mode === 'forward';
      var left = fwd ? { kind: 'host', label: api.t('عميل', 'client'), sub: '10.0.0.5' }
        : { kind: 'host', label: api.t('عميل', 'client'), sub: '203.0.113.9' };
      var right = fwd ? { kind: 'server', label: api.t('سيرفر', 'server'), sub: '93.184.216.34' }
        : { kind: 'server', label: api.t('سيرفرات داخلية', 'internal servers'), sub: '10.0.0.20-30' };

      NET.dev(ctx, w * 0.14, y, left.kind, { r: 14, color: '#37d6c2', label: left.label, sub: left.sub });
      NET.dev(ctx, w * 0.5, y, 'switch', { r: 18, color: '#9a8cf8', label: api.t('وسيط', 'proxy') });
      NET.dev(ctx, w * 0.86, y, right.kind, { r: 14, color: '#f7b23f', label: right.label, sub: right.sub });
      NET.arrow(ctx, w * 0.14 + 20, y, w * 0.5 - 22, y, { color: '#37d6c2', width: 2 });
      NET.arrow(ctx, w * 0.5 + 22, y, w * 0.86 - 20, y, { color: '#f7b23f', width: 2 });
      NET.text(ctx, fwd ? api.t('العميل بيثق في الوسيط', 'the client trusts the proxy') : api.t('العملاء بيثقوا في الوسيط', 'clients trust the proxy'),
        w * 0.32, y - 20, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, fwd ? api.t('السيرفر بيشوف الوسيط بس', 'the server only sees the proxy') : api.t('العملاء بيشوفوا الوسيط بس', 'clients only see the proxy'),
        w * 0.68, y - 20, { size: 9, align: 'center', color: 'rgba(147,166,192,.9)' });

      NET.text(ctx, fwd ? 'forward proxy' : 'reverse proxy', w / 2, h - 12, { size: 11, align: 'center', color: '#9a8cf8' });

      mWho.set(fwd ? api.t('العميل', 'the client') : api.t('السيرفر', 'the server'));
      mHidden.set(fwd ? api.t('العميل', 'the client') : api.t('السيرفرات', 'the servers'));
      mSees.set(fwd ? api.t('عنوان الوسيط', 'the proxy address') : api.t('عنوان الوسيط', 'the proxy address'));
      mUse.set(fwd ? api.t('تجاوز/فلترة', 'bypass/filter') : 'TLS + LB');
      fld.set([
        { k: api.t('النمط', 'type'), v: fwd ? 'forward' : 'reverse' },
        { k: api.t('يخدم', 'serves'), v: fwd ? 'client' : 'server' },
        { k: api.t('يخفي', 'hides'), v: fwd ? 'client' : 'servers' },
        { k: api.t('الشائع', 'typical'), v: fwd ? 'squid' : 'nginx / HAProxy' }
      ], api.t('الدور', 'role'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'النوع', en: 'Type' },
      options: [{ value: 'forward', label: api.t('أمامي', 'Forward') }, { value: 'reverse', label: api.t('عكسي', 'Reverse') }],
      value: 'reverse', onchange: function (v) { mode = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاتجاه هو كل حاجة. الأمامي بيحمي العميل، والعكسي بيحمي السيرفر. وكل «CDN» في الحقيقة وسيط عكسي على مستوى العالم.',
      '<b>Takeaway:</b> Direction is everything. A forward proxy protects the client and a reverse proxy protects the server, and every CDN is really a reverse proxy at global scale.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'cookies-sessions', num: 70, category: 'services',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><circle cx="9" cy="10" r="1"/><circle cx="14" cy="9" r="1"/><circle cx="11" cy="15" r="1"/></svg>',
  title: { ar: 'HTTP بينسى، والكوكي بتفكّره', en: 'HTTP forgets, the cookie reminds it' },
  subtitle: { ar: 'الكوكيز والجلسات', en: 'Cookies and sessions' },
  card: { ar: 'كل طلب مستقل، فالسيرفر محتاج علامة يعرف بيها العميل. الكوكي هي العلامة — ومحتاجة أعلام حماية صح.', en: 'Every request is independent, so the server needs a marker to recognise the client. The cookie is that marker, and it needs the right protection flags.' },
  fact: {
    ar: 'الكوكي: السيرفر بيبعت Set-Cookie، والمتصفح بيبعتها تلقائيًا مع كل طلب لنفس النطاق. الأعلام المهمة: Secure (HTTPS بس)، HttpOnly (JavaScript ما تقراهاش — حماية من XSS)، SameSite=Strict/Lax (تمنع إرسالها مع طلبات من مواقع تانية — حماية من CSRF)، وMax-Age. الكوكي بتحمل معرّف جلسة (session id) مش بيانات المستخدم. بدون HttpOnly، أي XSS بياخد الجلسة كاملة.',
    en: 'The server sends Set-Cookie and the browser attaches it to every later request for that domain. The flags that matter: Secure, which limits it to HTTPS; HttpOnly, which hides it from JavaScript and blunts cross-site scripting; SameSite set to Lax or Strict, which stops it riding along with requests from other sites and blunts CSRF; and Max-Age. A cookie should carry a session identifier, never user data. Without HttpOnly a single XSS steals the session.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل HttpOnly وشوف سكربت في الصفحة يقدر يقرا الكوكي وياخد الجلسة.',
    en: '<b>Try this:</b> turn HttpOnly off and a script on the page can read the cookie and take the session.'
  },
  schematic: true,
  source: { label: 'RFC 6265 (cookies), RFC 6265bis (SameSite), OWASP session management', url: 'https://en.wikipedia.org/wiki/HTTP_cookie' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var httpOnly = true, secure = true, sameSite = 'lax';

    var mRisk = api.metric({ label: { ar: 'الخطر', en: 'Risk' }, unit: '' });
    var mXss = api.metric({ label: { ar: 'XSS', en: 'XSS' }, unit: '' });
    var mCsrf = api.metric({ label: { ar: 'CSRF', en: 'CSRF' }, unit: '' });
    var mSent = api.metric({ label: { ar: 'الإرسال', en: 'Sent' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.30;
      NET.dev(ctx, 70, y, 'host', { r: 13, color: '#37d6c2', label: api.t('متصفح', 'browser') });
      NET.dev(ctx, w - 70, y, 'server', { r: 13, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      NET.link(ctx, 86, y, w - 86, y, { color: secure ? 'rgba(55,214,194,.7)' : 'rgba(239,100,114,.6)', dash: secure ? null : [4, 3] });

      var cookie = 'Set-Cookie: sid=8f2a…; ' + (secure ? 'Secure; ' : '') + (httpOnly ? 'HttpOnly; ' : '') + 'SameSite=' + sameSite;
      NET.text(ctx, cookie, w / 2, y - 22, { size: 9.5, align: 'center', color: '#9a8cf8', mono: true });

      // محاولات الاختراق
      var rows = [
        { n: 'XSS: document.cookie', ok: !httpOnly, c: '#ef6472' },
        { n: 'CSRF: طلب من موقع تاني', ok: sameSite === 'none', c: '#f7b23f' },
        { n: api.t('اعتراض على HTTP', 'sniffing over HTTP'), ok: !secure, c: '#e879a6' }
      ];
      rows.forEach(function (r, i) {
        var ry = h * 0.56 + i * 22;
        NET.text(ctx, (r.ok ? '✗ ' : '✓ ') + r.n, 40, ry, { size: 10, color: r.ok ? '#ef6472' : '#5bd97a' });
      });

      mRisk.set((!httpOnly ? 1 : 0) + (sameSite === 'none' ? 1 : 0) + (!secure ? 1 : 0) === 0 ? api.t('منخفض', 'low') : (!httpOnly && sameSite === 'none' ? api.t('عالٍ', 'high') : api.t('متوسط', 'medium')));
      mXss.set(httpOnly ? api.t('محجوب', 'blocked') : api.t('مكشوف', 'exposed'));
      mCsrf.set(sameSite === 'none' ? api.t('مكشوف', 'exposed') : api.t('محجوب', 'blocked'));
      mSent.set(secure ? 'HTTPS' : 'HTTP/HTTPS');
      fld.set([
        { k: 'Secure', v: secure ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: 'HttpOnly', v: httpOnly ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: 'SameSite', v: sameSite },
        { k: 'Max-Age', v: '3600' }
      ], api.t('الكوكي', 'the cookie'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'HttpOnly', en: 'HttpOnly' }, value: true,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { httpOnly = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Secure', en: 'Secure' }, value: true,
      onLabel: { ar: 'HTTPS بس', en: 'HTTPS only' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { secure = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'SameSite', en: 'SameSite' },
      options: [{ value: 'strict', label: 'Strict' }, { value: 'lax', label: 'Lax' }, { value: 'none', label: 'None' }],
      value: 'lax', onchange: function (v) { sameSite = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الكوكي بتحمل معرّف مش بيانات. والأعلام التلاتة (Secure, HttpOnly, SameSite) هي الفرق بين جلسة محمية وجلسة قابلة للسرقة.',
      '<b>Takeaway:</b> A cookie carries an identifier, not data. The three flags, Secure, HttpOnly and SameSite, are the difference between a protected session and a stealable one.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'nat-pat', num: 71, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="7" height="6" rx="1.5"/><rect x="14" y="9" width="7" height="6" rx="1.5"/><path d="M10 12h4"/><path d="M7 5v3M17 16v3" opacity=".5"/></svg>',
  title: { ar: 'خمسين جهاز بعنوان واحد', en: 'Fifty devices behind one address' },
  subtitle: { ar: 'NAT و PAT', en: 'NAT and PAT' },
  card: { ar: 'الراوتر بيبدّل عنوان المصدر والمنفذ، ويسجّل التبديل في جدول. الرد بيرجع للعنوان العام، والجدول بيرجّعه للجهاز الصح.', en: 'The router rewrites the source address and port and records the mapping. Replies come back to the public address and the table sends each one to the right device.' },
  fact: {
    ar: 'NAT (RFC 3022) بيترجم عنوان المصدر لعنوان الراوتر العام. PAT (المعروف كـNAT overload) بيستخدم المنفذ كمان: كل جهاز داخلي بياخد منفذ مختلف على العنوان العام، فالجدول بيفرّق بينهم. الجدول فيه: (IP داخلي، منفذ داخلي) ↔ (IP عام، منفذ عام). المشكلة: الاتصال لازم يبدأ من الداخل، لأن مفيش مدخل في الجدول للاتصالات الجاية من برّه — ولهذا محتاج port forwarding. المنافذ العامة المتاحة ~64 ألف لكل عنوان عام.',
    en: 'NAT per RFC 3022 translates the source address to the router\'s public address. PAT, also called NAT overload, also rewrites the port, so each internal device gets a different public port and the table keeps them apart. Each entry maps an internal address and port to a public address and port. The catch is that the connection must start inside, because nothing in the table invites inbound traffic, which is why port forwarding exists. One public address offers about 64,000 ports.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الأجهزة وشوف المنافذ العامة بتتوزّع، وبعدين شوف ليه الاتصال من برّه بيفشل.',
    en: '<b>Try this:</b> add devices and watch the public ports fan out, then see why an inbound connection fails.'
  },
  schematic: true,
  source: { label: 'RFC 3022 (NAT), RFC 4787 (NAT behavioural requirements)', url: 'https://en.wikipedia.org/wiki/Network_address_translation' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var devices = 3, inbound = false;

    var mEntries = api.metric({ label: { ar: 'مدخلات', en: 'Entries' } });
    var mPorts = api.metric({ label: { ar: 'منافذ مستخدمة', en: 'Ports used' } });
    var mState = api.metric({ label: { ar: 'الاتجاه', en: 'Direction' }, unit: '' });
    var mIn = api.metric({ label: { ar: 'اتصال خارجي', en: 'Inbound' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y0 = h * 0.20;
      var rx = w * 0.52;
      NET.dev(ctx, rx, h * 0.5, 'router', { r: 18, color: '#f7b23f', label: api.t('راوتر NAT', 'NAT router'), sub: '203.0.113.7' });
      NET.dev(ctx, w - 50, h * 0.5, 'cloud', { r: 16, color: '#4aa8e0', label: api.t('الإنترنت', 'Internet') });
      NET.link(ctx, rx + 20, h * 0.5, w - 68, h * 0.5, { color: 'rgba(74,168,224,.6)' });

      for (var i = 0; i < devices; i++) {
        var y = y0 + i * 34;
        var x = 60;
        NET.dev(ctx, x, y + 14, 'host', { r: 10, color: '#37d6c2', label: 'PC' + (i + 1) });
        NET.link(ctx, x + 12, y + 14, rx - 20, h * 0.5, { color: 'rgba(55,214,194,.45)' });
        NET.text(ctx, '192.168.1.' + (10 + i) + ':443 → 203.0.113.7:' + (50000 + i), x + 20, y + 10,
          { size: 8.5, color: 'rgba(200,215,235,.85)', mono: true });
      }

      if (inbound) {
        NET.arrow(ctx, w - 68, h * 0.5 + 14, rx + 22, h * 0.5 + 14, { color: '#ef6472', width: 2 });
        NET.text(ctx, api.t('اتصال من برّه مرفوض — مفيش مدخل في الجدول', 'inbound refused — no entry in the table'),
          w / 2, h - 12, { size: 10, align: 'center', color: '#ef6472' });
      } else {
        NET.text(ctx, api.t('الاتصال يبدأ من الداخل دايمًا', 'connections always start inside'),
          w / 2, h - 12, { size: 10, align: 'center', color: '#5bd97a' });
      }

      mEntries.set(String(devices));
      mPorts.set(String(devices));
      mState.set(inbound ? api.t('وارد', 'inbound') : api.t('صادر', 'outbound'));
      mIn.set(inbound ? api.t('مرفوض', 'refused') : api.t('مسموح لو forward', 'allowed via forward'));
      fld.set([
        { k: api.t('العنوان العام', 'public'), v: '203.0.113.7' },
        { k: api.t('الداخلي', 'inside'), v: '192.168.1.0/24' },
        { k: api.t('الجدول', 'table'), v: devices + ' ' + api.t('مدخل', 'entries') },
        { k: api.t('المنافذ', 'ports'), v: '50000-5000' + (devices - 1) }
      ], api.t('الترجمة', 'translation'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'أجهزة داخلية', en: 'Inside devices' }, min: 1, max: 6, step: 1, value: devices,
      oninput: function (v) { devices = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'اتصال من الخارج', en: 'Inbound attempt' }, value: false,
      onLabel: { ar: 'بيحاول', en: 'trying' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { inbound = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> NAT حلّ نقص العناوين، بس خلّى الاتصال من برّه محتاج إعداد صريح. أي «سيرفر في البيت» محتاج port forwarding أو ثقب NAT.',
      '<b>Takeaway:</b> NAT solved the address shortage and made inbound connections require explicit setup, which is why any home server needs port forwarding or NAT traversal.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'nat-traversal', num: 72, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h6v8H4zM14 8h6v8h-6z"/><path d="M10 12h4" stroke-dasharray="3 3"/></svg>',
  title: { ar: 'إزاي اتنين ورا NAT بيتكلموا؟', en: 'How two hosts behind NATs talk' },
  subtitle: { ar: 'ثقب NAT والمرحّل', en: 'NAT traversal and relaying' },
  card: { ar: 'كل واحد بيبعت للتانى في نفس اللحظة، فالجدول بيفتح مدخل للاتجاهين. لو فشل، فيه سيرفر وسيط بياخد الترافيك كله.', en: 'Both sides send at the same moment, so each table opens an entry both ways. When that fails, a relay server carries the traffic instead.' },
  fact: {
    ar: 'ثقب NAT (hole punching): كل طرف بيبعت حزمة للتانى (عبر سيرفر تنسيق بيعرف العناوين)، فكل راوتر NAT بيسجّل مدخل صادر، وبعدها الحزم الجاية من برّه بتتقبل لأن المدخل موجود. بيشتغل مع NAT متماثل؟ لأ — NAT المتماثل بيدي منفذ مختلف لكل وجهة، فالثقب بيفشل. الحلول: STUN (اكتشاف العنوان العام)، TURN (مرحّل بياخد الترافيك لما الثقب يفشل)، ICE (بيجرّب الاتنين). ده أساس WebRTC وVoIP والألعاب.',
    en: 'Hole punching: each side sends a packet to the other, using a coordination server that knows both addresses, so each NAT records an outbound entry and later inbound packets are accepted because the entry exists. It fails with symmetric NAT, which assigns a different port per destination, so the hole points the wrong way. The toolkit is STUN to discover the public address, TURN as a relay when punching fails, and ICE to try both, and it is the basis of WebRTC, VoIP and games.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي NAT متماثل وشوف الثقب بيفشل والمرحّل بيشتغل — واقرأ تكلفته.',
    en: '<b>Try this:</b> set symmetric NAT and the hole fails while the relay takes over; read what the relay costs.'
  },
  schematic: true,
  source: { label: 'RFC 5389 (STUN), RFC 5766 (TURN), RFC 8445 (ICE)', url: 'https://en.wikipedia.org/wiki/NAT_traversal' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var symmetric = false, relay = false;

    var mPath = api.metric({ label: { ar: 'المسار', en: 'Path' }, unit: '' });
    var mLat = api.metric({ label: { ar: 'الزمن', en: 'Latency' }, unit: 'ms' });
    var mLoad = api.metric({ label: { ar: 'حمل المرحّل', en: 'Relay load' }, unit: '%' });
    var mWorks = api.metric({ label: { ar: 'الثقب', en: 'Hole punch' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.36;
      var xa = 60, xn1 = w * 0.26, xs = w * 0.5, xn2 = w * 0.74, xb = w - 60;
      NET.dev(ctx, xa, y, 'host', { r: 12, color: '#37d6c2', label: 'A' });
      NET.dev(ctx, xn1, y, 'switch', { r: 14, color: '#f7b23f', label: 'NAT1' });
      NET.dev(ctx, xs, y, 'server', { r: 12, color: '#9a8cf8', label: api.t('تنسيق', 'signalling') });
      NET.dev(ctx, xn2, y, 'switch', { r: 14, color: '#f7b23f', label: 'NAT2' });
      NET.dev(ctx, xb, y, 'host', { r: 12, color: '#37d6c2', label: 'B' });

      var ok = !symmetric;
      if (!symmetric) {
        NET.link(ctx, xa + 14, y, xn1 - 16, y, { color: 'rgba(55,214,194,.8)', width: 2 });
        NET.link(ctx, xn1 + 16, y - 10, xn2 - 16, y - 10, { color: 'rgba(55,214,194,.8)', width: 2, dash: [5, 3] });
        NET.link(ctx, xn2 + 16, y, xb - 14, y, { color: 'rgba(55,214,194,.8)', width: 2 });
        NET.text(ctx, api.t('ثقب مباشر', 'direct hole'), w / 2, y - 26, { size: 10, align: 'center', color: '#5bd97a' });
      } else {
        NET.link(ctx, xa + 14, y, xn1 - 16, y, { color: 'rgba(120,160,200,.4)' });
        NET.link(ctx, xn2 + 16, y, xb - 14, y, { color: 'rgba(120,160,200,.4)' });
        // المرحّل عبر سيرفر
        ctx.save(); ctx.strokeStyle = '#ef6472'; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.moveTo(xn1 + 10, y + 12); ctx.lineTo(xs - 14, y + 40); ctx.lineTo(xn2 - 10, y + 12); ctx.stroke(); ctx.restore();
        NET.text(ctx, api.t('الترافيك بيعدّي من المرحّل', 'traffic goes through the relay'), w / 2, y + 58,
          { size: 10, align: 'center', color: '#ef6472' });
      }
      NET.text(ctx, symmetric ? api.t('NAT متماثل: الثقب فشل', 'symmetric NAT: punching failed') : api.t('NAT عادي: الثقب نجح', 'ordinary NAT: punching works'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: symmetric ? '#ef6472' : '#5bd97a' });

      mPath.set(symmetric ? api.t('مرحّل', 'relay') : api.t('مباشر', 'direct'));
      mLat.set(symmetric ? '120' : '35');
      mLoad.set(symmetric ? '100' : '0');
      mWorks.set(ok ? api.t('نجح', 'worked') : api.t('فشل', 'failed'));
      fld.set([
        { k: api.t('النوع', 'nat type'), v: symmetric ? 'symmetric' : 'cone' },
        { k: 'STUN', v: api.t('اكتشاف العنوان', 'address discovery') },
        { k: 'TURN', v: symmetric ? api.t('مستخدم', 'in use') : api.t('احتياطي', 'standby') },
        { k: api.t('الزمن', 'latency'), v: (symmetric ? 120 : 35) + ' ms' }
      ], api.t('الاختبار', 'the test'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'NAT متماثل', en: 'Symmetric NAT' }, value: false,
      onLabel: { ar: 'متماثل', en: 'symmetric' }, offLabel: { ar: 'عادي', en: 'cone' },
      onchange: function (v) { symmetric = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاتصال من برّه مش مستحيل، هو محتاج اتفاق بين الطرفين. ولما الثقب يفشل، المرحّل بيحلّ — بس بزمن أعلى وحمل على سيرفر.',
      '<b>Takeaway:</b> Inbound connections are not impossible, they need both sides to agree. When punching fails the relay saves the call, at a latency and server cost.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'firewall-state', num: 73, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 9h16M4 14h16M9 4v16M15 4v16" opacity=".45"/></svg>',
  title: { ar: 'جدار ناري بيحتفظ بالحالة', en: 'A firewall that remembers' },
  subtitle: { ar: 'فلترة بدون حالة مقابل بحالة', en: 'Stateless vs stateful filtering' },
  card: { ar: 'بدون حالة، كل حزمة بتتحاكم لوحدها، فالرد لازم يتسمح بقاعدة صريحة. بحالة، الجدار بيعرف إن الرد ده تابع لاتصال مسموح.', en: 'Stateless means every packet is judged alone, so replies need their own rule. Stateful means the firewall knows the reply belongs to an allowed connection.' },
  fact: {
    ar: 'الفلترة بدون حالة (ACL): كل حزمة بتتفحص على حدة بقواعد (مصدر، وجهة، منفذ، بروتوكول). عيبها: لازم تسمح بالردود في الاتجاه التاني، والمنافذ المؤقتة بتصعّب ده. الفلترة بحالة: الجدار بيسجّل الاتصالات في جدول (من بدأ، الوجهة، المنفذ، الحالة) وبيسمح بالردود تلقائيًا — لأنها معروفة كجزء من الاتصال. TCP بيعتمد على الأعلام (SYN/ACK)، وUDP محتاج مؤقّت (30-120 ثانية). الجدران الحديثة بتبقى بحالة افتراضيًا.',
    en: 'Stateless filtering, an ACL, checks each packet against rules on source, destination, port and protocol. The cost is that replies need their own rule, and ephemeral ports make that awkward. Stateful filtering keeps a connection table recording who initiated, to where, on which port and in what state, and then accepts replies automatically because they belong to a known connection. TCP state comes from the flags; UDP needs a timeout of 30 to 120 seconds. Modern firewalls are stateful by default.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل لـ«بدون حالة» وشوف الرد على اتصال مسموح بيتمنع.',
    en: '<b>Try this:</b> switch to stateless and the reply to an allowed connection gets dropped.'
  },
  schematic: true,
  source: { label: 'RFC 2979, NIST SP 800-41 (firewall guidelines)', url: 'https://en.wikipedia.org/wiki/Stateful_firewall' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var stateful = true;

    var mTable = api.metric({ label: { ar: 'جدول الحالة', en: 'State table' } });
    var mOut = api.metric({ label: { ar: 'صادر', en: 'Outbound' }, unit: '' });
    var mIn = api.metric({ label: { ar: 'وارد', en: 'Inbound' }, unit: '' });
    var mRule = api.metric({ label: { ar: 'قواعد', en: 'Rules' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.34;
      NET.dev(ctx, 70, y, 'host', { r: 13, color: '#37d6c2', label: api.t('داخلي', 'inside'), sub: '10.0.0.5' });
      NET.dev(ctx, w * 0.5, y, 'firewall', { r: 18, color: '#f7b23f', label: api.t('جدار', 'firewall') });
      NET.dev(ctx, w - 70, y, 'cloud', { r: 16, color: '#4aa8e0', label: api.t('الإنترنت', 'Internet') });
      NET.arrow(ctx, 90, y - 6, w * 0.5 - 22, y - 6, { color: '#5bd97a', width: 2 });
      var replyOk = stateful;
      NET.arrow(ctx, w * 0.5 + 22, y + 10, w - 90, y + 10, { color: replyOk ? '#5bd97a' : '#ef6472', width: 2, dash: replyOk ? null : [4, 3] });

      NET.text(ctx, api.t('صادر: مسموح', 'outbound: allowed'), w * 0.3, y - 22, { size: 9.5, align: 'center', color: '#5bd97a' });
      NET.text(ctx, replyOk ? api.t('الوارد (رد): مسموح', 'inbound reply: allowed') : api.t('الوارد (رد): ممنوع', 'inbound reply: blocked'),
        w * 0.72, y - 6, { size: 9.5, align: 'center', color: replyOk ? '#5bd97a' : '#ef6472' });
      NET.text(ctx, stateful ? api.t('الجدار بيعرف الرد من الجدول', 'the firewall recognises the reply from its table')
        : api.t('كل حزمة بتتحاكم لوحدها', 'each packet is judged alone'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: stateful ? '#5bd97a' : '#ef6472' });

      mTable.set(stateful ? '1' : '—');
      mOut.set(api.t('مسموح', 'allowed'));
      mIn.set(replyOk ? api.t('مسموح', 'allowed') : api.t('ممنوع', 'blocked'));
      mRule.set(stateful ? '1' : '2');
      fld.set([
        { k: api.t('النمط', 'mode'), v: stateful ? api.t('بحالة', 'stateful') : api.t('بدون حالة', 'stateless') },
        { k: api.t('الجدول', 'table'), v: stateful ? '10.0.0.5:51515 → 93.184.216.34:443 ESTABLISHED' : '—' },
        { k: api.t('القاعدة', 'rule'), v: 'allow out tcp/443' },
        { k: 'timeout', v: 'TCP 3600 s / UDP 60 s' }
      ], api.t('الجدار', 'firewall'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'فلترة بحالة', en: 'Stateful filtering' }, value: true,
      onLabel: { ar: 'بحالة', en: 'stateful' }, offLabel: { ar: 'بدون حالة', en: 'stateless' },
      onchange: function (v) { stateful = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> «بحالة» مش تحسين صغير، هو الفرق بين جدار بيشتغل وجدار بيمنع الاستخدام. ولهذا الجدران بدون حالة محتاجة قاعدة للردود.',
      '<b>Takeaway:</b> Statefulness is not a small improvement, it is the difference between a firewall that works and one that breaks usage, which is why stateless setups need reply rules.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'rule-order', num: 74, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 11h16M4 16h16M4 21h16" opacity=".5"/><path d="M7 3v6" /><circle cx="7" cy="9" r="1.6"/></svg>',
  title: { ar: 'الترتيب بيفرق أكتر من القواعد', en: 'The order matters more than the rules' },
  subtitle: { ar: 'أول قاعدة بتطابق هي اللي بتحكم', en: 'First match wins' },
  card: { ar: 'القواعد بتتقرأ من فوق لتحت، وأول قاعدة بتطابق بتقرر. قاعدة «اسمح للكل» فوق «امنع هذا» بتلغيها.', en: 'Rules are read top to bottom and the first match decides. An allow-all above a deny rule cancels it.' },
  fact: {
    ar: 'جدران الشبكة بتستخدم «أول تطابق» (first match): القواعد بتتقرأ بالترتيب، وأول واحدة بتطابق الحزمة هي اللي بتقرر — والباقي بيتجاهل. عشان كده القواعد المحددة بتيجي فوق العامة، والمنع بتيجي فوق السماح. القاعدة الأخيرة عادة «امنع الكل» (default deny) عشان أي حاجة مش مسموحة صريحًا تترفض. خطأ شائع: قاعدة allow all في الأول بتخلي كل القواعد اللي بعدها بلا معنى.',
    en: 'Network firewalls use first match: rules are read in order and the first that matches the packet decides, ignoring the rest. Specific rules therefore go above general ones, and denies above allows. The last rule is usually deny all, so anything not explicitly permitted is refused. The common mistake is an allow-all at the top, which makes every rule below it pointless.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «اسمح للكل» لفوق وشوف قاعدة المنع بتتعطّل.',
    en: '<b>Try this:</b> move the allow-all rule to the top and the deny rule stops working.'
  },
  schematic: true,
  source: { label: 'NIST SP 800-41 Rev.1 §2.3 (rule ordering)', url: 'https://en.wikipedia.org/wiki/Firewall_(computing)#First-match_rules' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var order = ['deny-bad', 'allow-web', 'deny-all'];

    var mHit = api.metric({ label: { ar: 'القاعدة المطابقة', en: 'Matched rule' }, unit: '' });
    var mResult = api.metric({ label: { ar: 'النتيجة', en: 'Result' }, unit: '' });
    var mReach = api.metric({ label: { ar: 'القواعد الفعّالة', en: 'Effective' } });
    var mTest = api.metric({ label: { ar: 'الاختبار', en: 'Test' }, unit: '' });
    var fld = api.fields();

    var RULES = {
      'deny-bad': { ar: 'امنع من 198.51.100.0/24', en: 'deny from 198.51.100.0/24', match: true, allow: false },
      'allow-web': { ar: 'اسمح بـtcp/443 من الكل', en: 'allow tcp/443 from any', match: true, allow: true },
      'deny-all': { ar: 'امنع الكل', en: 'deny all', match: true, allow: false }
    };

    function evaluate() {
      for (var i = 0; i < order.length; i++) {
        var r = RULES[order[i]];
        if (r.match) return { key: order[i], allow: r.allow, index: i };
      }
      return { key: 'deny-all', allow: false, index: order.length };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var res = evaluate();
      var y = 28, rowH = 30;
      order.forEach(function (k, i) {
        var r = RULES[k];
        var on = k === res.key;
        ctx.fillStyle = on ? (r.allow ? 'rgba(91,217,122,.22)' : 'rgba(239,100,114,.22)') : 'rgba(12,22,36,.9)';
        ctx.strokeStyle = on ? (r.allow ? '#5bd97a' : '#ef6472') : 'rgba(120,160,200,.2)';
        ctx.lineWidth = on ? 1.8 : 1;
        NET.rr(ctx, 22, y + i * rowH, w - 44, rowH - 6, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, (i + 1) + '. ' + api.pick(r), 32, y + i * rowH + rowH / 2,
          { size: 10, color: on ? (r.allow ? '#5bd97a' : '#ef6472') : 'rgba(200,215,235,.9)' });
        if (on) NET.text(ctx, api.t('مطابقة', 'match'), w - 32, y + i * rowH + rowH / 2,
          { size: 9.5, align: 'right', color: r.allow ? '#5bd97a' : '#ef6472' });
      });
      NET.text(ctx, api.t('حزمة: tcp/443 من 198.51.100.7', 'packet: tcp/443 from 198.51.100.7'), w / 2, h - 12,
        { size: 10.5, align: 'center', color: '#e8f0fa', mono: true });

      mHit.set(api.pick(RULES[res.key]));
      mResult.set(res.allow ? api.t('مسموح', 'allowed') : api.t('ممنوع', 'blocked'));
      mReach.set(String(order.length - res.index));
      mTest.set('tcp/443');
      fld.set(order.map(function (k, i) {
        return { k: String(i + 1), v: api.pick(RULES[k]), note: k === res.key ? api.t('مطابقة', 'match') : '' };
      }), api.t('القواعد', 'rules'));
    }

    function move(k, dir) {
      var i = order.indexOf(k);
      var j = i + dir;
      if (j < 0 || j >= order.length) return;
      order.splice(i, 1); order.splice(j, 0, k);
      draw();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'حرّك «اسمح للكل»', en: 'Move allow-all' },
      options: [{ value: 'up', label: api.t('لفوق', 'Up') }, { value: 'down', label: api.t('لتحت', 'Down') }],
      value: 'down', onchange: function (v) { move('allow-web', v === 'up' ? -1 : 1); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'حرّك «امنع من الشبكة»', en: 'Move deny-block' },
      options: [{ value: 'up', label: api.t('لفوق', 'Up') }, { value: 'down', label: api.t('لتحت', 'Down') }],
      value: 'up', onchange: function (v) { move('deny-bad', v === 'up' ? -1 : 1); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> في جدار «أول تطابق»، مكان القاعدة أهم من وجودها. القاعدة العامة فوق المحددة بتلغيها — وده أشهر خطأ في إعداد الجدران.',
      '<b>Takeaway:</b> In a first-match firewall the position of a rule matters more than its existence. A general rule above a specific one cancels it, the most common firewall mistake.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'vpn-overhead', num: 75, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="10" width="16" height="9" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  title: { ar: 'النفق بياكل من الحمولة', en: 'The tunnel eats into the payload' },
  subtitle: { ar: 'تكلفة تغليف VPN', en: 'The cost of VPN encapsulation' },
  card: { ar: 'كل نفق بيضيف هيدر جديد حوالين الباكيت، فالحمولة المسموحة بتقل — وده بيكسر أحجام كبيرة من غير تعديل MSS.', en: 'Every tunnel adds another header around the packet, so the usable payload shrinks, which breaks large transfers unless the MSS is adjusted.' },
  fact: {
    ar: 'IPsec في النمط النفق (ESP): 20 بايت هيدر IP جديد + 8 ESP + IV 8-16 + padding + 12-16 مصادقة ≈ 50-73 بايت زيادة. WireGuard: 60 بايت تقريبًا. OpenVPN على UDP: 69 بايت. النتيجة: الحمولة الفعلية بتنزل من 1460 لـ1380-1410، ولازم MSS clamping على الراوتر عشان الأجهزة ما تعيدش إرسال باكيتات مش داخلة. لو مش متظبّط، بتلاقي الاتصال بيفتح والصفحات الصغيرة بتظهر والملفات الكبيرة بتعلّق — نفس مشكلة الثقب الأسود.',
    en: 'IPsec in tunnel mode adds about 50 to 73 bytes: a new 20-byte IP header, 8 bytes of ESP, an 8 to 16-byte IV, padding and 12 to 16 bytes of authentication. WireGuard costs about 60 and OpenVPN over UDP about 69. The effective payload drops from 1460 to somewhere near 1380, so MSS clamping on the router is required to stop hosts retransmitting packets that cannot fit. Without it, connections open, small pages load and large transfers hang, exactly the black-hole pattern.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين النغمات وشوف الهيدر الزيادة والحمولة الفعلية.',
    en: '<b>Try this:</b> switch tunnel types and read the added header and the effective payload.'
  },
  schematic: true,
  source: { label: 'RFC 4301 (IPsec), RFC 4303 (ESP), WireGuard whitepaper', url: 'https://en.wikipedia.org/wiki/IPsec' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var tunnel = 'ipsec';

    var mOver = api.metric({ label: { ar: 'الزيادة', en: 'Overhead' }, unit: 'B' });
    var mPayload = api.metric({ label: { ar: 'الحمولة', en: 'Payload' }, unit: 'B' });
    var mEff = api.metric({ label: { ar: 'الكفاءة', en: 'Efficiency' }, unit: '%' });
    var mMss = api.metric({ label: { ar: 'MSS المقترح', en: 'MSS' }, unit: 'B' });
    var fld = api.fields();

    function calc() {
      var extra = tunnel === 'ipsec' ? 73 : tunnel === 'wireguard' ? 60 : 69;
      var payload = 1500 - 20 - 20 - extra; // MTU - IP - TCP - tunnel
      return { extra: extra, payload: payload, eff: payload / 1500 * 100, mss: payload };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var segs = [
        { n: api.t('نفق', 'tunnel'), b: c.extra, c: '#ef6472' },
        { n: 'IPv4', b: 20, c: '#f7b23f' },
        { n: 'TCP', b: 20, c: '#9a8cf8' },
        { n: api.t('بيانات', 'data'), b: c.payload, c: '#37d6c2' }
      ];
      NET.strip(ctx, 24, h * 0.32, w - 48, 40, segs, { span: 1500, min: 10, size: 9 });
      NET.text(ctx, api.t('إطار 1500 بايت', 'a 1500-byte frame'), 24, h * 0.32 - 12, { size: 9.5, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, tunnel.toUpperCase() + ' · +' + c.extra + ' B', w - 24, h * 0.32 - 12,
        { size: 10, align: 'right', color: '#ef6472', mono: true });
      NET.text(ctx, api.t('الحمولة الفعلية', 'effective payload') + ' ' + c.payload + ' B', w / 2, h - 12,
        { size: 10.5, align: 'center', color: '#e8f0fa' });

      mOver.set(String(c.extra));
      mPayload.set(String(c.payload));
      mEff.set(c.eff.toFixed(0));
      mMss.set(String(c.mss));
      fld.set([
        { k: api.t('النفق', 'tunnel'), v: tunnel },
        { k: api.t('الزيادة', 'overhead'), v: c.extra + ' B' },
        { k: api.t('الحمولة', 'payload'), v: c.payload + ' B' },
        { k: 'MSS', v: c.mss + ' B' },
        { k: 'MTU', v: '1500 B' }
      ], api.t('الحساب', 'the arithmetic'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع النفق', en: 'Tunnel' },
      options: [{ value: 'ipsec', label: 'IPsec' }, { value: 'wireguard', label: 'WireGuard' }, { value: 'openvpn', label: 'OpenVPN' }],
      value: 'ipsec', onchange: function (v) { tunnel = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل نفق بيقصّ من الحمولة. عشان VPN يشتغل صح، لازم MSS clamping — وإلا هتلاقي مواقع شغالة وملفات واقفة.',
      '<b>Takeaway:</b> Every tunnel shortens the payload. A VPN needs MSS clamping to work properly, or you get sites that load and files that stall.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'vpn-vs-proxy', num: 76, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h16"/><path d="M7 8v8M17 8v8" opacity=".5"/><circle cx="12" cy="12" r="2"/></svg>',
  title: { ar: 'VPN مش وكيل، والوكيل مش VPN', en: 'A VPN is not a proxy, and a proxy is not a VPN' },
  subtitle: { ar: 'الفرق في الطبقة', en: 'The difference is the layer' },
  card: { ar: 'الـVPN بيشفّر كل الترافيك على مستوى الشبكة، والوكيل بيشتغل على مستوى التطبيق — متصفح واحد بس.', en: 'A VPN encrypts all traffic at the network layer; a proxy works per application, so only the browser it is configured in.' },
  fact: {
    ar: 'VPN بيشتغل في الطبقة 3 (IPsec) أو 4/5 (TLS VPN زي OpenVPN وWireGuard): كل الترافيك من الجهاز بيعدّي في النفق، وبيظهر للسيرفر إنه من عنوان واحد. الوكيل بيشتغل في طبقة التطبيق: المتصفح بيبعت طلباته للوكيل، والباقي (تطبيقات، DNS أحيانًا) بيمشي عادي. النتيجة: VPN بيحمي كل حاجة بس أبطأ وأثقل؛ الوكيل أسرع وأخف بس بيحمي تطبيق واحد. و«VPN مجاني» بتبيع بياناتك — ده مش تفصيلة صغيرة.',
    en: 'A VPN runs at layer 3 with IPsec or at layers 4 and 5 with OpenVPN or WireGuard: all traffic from the device goes through the tunnel and the far end sees one address. A proxy runs at the application layer: the browser sends its requests through it while everything else, including DNS in some cases, goes direct. So a VPN protects everything and costs speed and complexity, while a proxy is light and protects one application. Free VPNs sell your data, which is not a small detail.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين VPN ووكيل وشوف إيه اللي بيعدّي وإيه اللي بيفضل برّه.',
    en: '<b>Try this:</b> switch between VPN and proxy and see what goes through and what stays outside.'
  },
  schematic: true,
  source: { label: 'RFC 4301 (IPsec), WireGuard whitepaper, RFC 9110 §7 (proxies)', url: 'https://en.wikipedia.org/wiki/Virtual_private_network' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var mode = 'vpn';

    var mScope = api.metric({ label: { ar: 'التغطية', en: 'Scope' }, unit: '' });
    var mLayer = api.metric({ label: { ar: 'الطبقة', en: 'Layer' }, unit: '' });
    var mEnc = api.metric({ label: { ar: 'تشفير', en: 'Encryption' }, unit: '' });
    var mCost = api.metric({ label: { ar: 'التكلفة', en: 'Cost' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.34;
      var apps = [{ n: api.t('متصفح', 'browser'), on: true }, { n: api.t('بريد', 'mail'), on: mode === 'vpn' }, { n: api.t('لعبة', 'game'), on: mode === 'vpn' }, { n: 'DNS', on: mode === 'vpn' }];
      NET.dev(ctx, 70, y, 'host', { r: 13, color: '#37d6c2', label: api.t('جهازك', 'your PC') });
      NET.dev(ctx, w * 0.5, y, mode === 'vpn' ? 'router' : 'switch', { r: 18, color: '#9a8cf8', label: mode === 'vpn' ? 'VPN' : api.t('وكيل', 'proxy') });
      NET.dev(ctx, w - 70, y, 'cloud', { r: 16, color: '#4aa8e0', label: api.t('الإنترنت', 'Internet') });

      apps.forEach(function (a, i) {
        var ay = h * 0.66 + i * 18;
        NET.text(ctx, (a.on ? '✓ ' : '✗ ') + a.n, 60, ay, { size: 9.5, color: a.on ? '#5bd97a' : 'rgba(147,166,192,.6)' });
        if (a.on) NET.link(ctx, 90, ay - 4, w * 0.5 - 20, y + 14, { color: 'rgba(91,217,122,.35)', width: 1 });
      });
      NET.text(ctx, mode === 'vpn' ? api.t('كل الترافيك في نفق واحد', 'all traffic in one tunnel')
        : api.t('المتصفح بس', 'the browser only'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: '#9a8cf8' });

      mScope.set(mode === 'vpn' ? api.t('الجهاز كله', 'whole device') : api.t('تطبيق واحد', 'one app'));
      mLayer.set(mode === 'vpn' ? '3 (IP)' : '7 (HTTP)');
      mEnc.set(mode === 'vpn' ? api.t('كل شيء', 'everything') : api.t('حسب البروتوكول', 'per protocol'));
      mCost.set(mode === 'vpn' ? api.t('أعلى', 'higher') : api.t('أقل', 'lower'));
      fld.set([
        { k: api.t('النمط', 'type'), v: mode.toUpperCase() },
        { k: api.t('الطبقة', 'layer'), v: mode === 'vpn' ? 'network' : 'application' },
        { k: api.t('التغطية', 'scope'), v: mode === 'vpn' ? 'all apps' : 'browser' },
        { k: 'DNS', v: mode === 'vpn' ? api.t('داخل النفق', 'inside tunnel') : api.t('برّه', 'outside') }
      ], api.t('المقارنة', 'comparison'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'النمط', en: 'Mode' },
      options: [{ value: 'vpn', label: 'VPN' }, { value: 'proxy', label: api.t('وكيل', 'Proxy') }],
      value: 'vpn', onchange: function (v) { mode = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الفرق مش في السرعة، في النطاق. الـVPN بيغطي الجهاز كله والوكيل بيغطي تطبيق. اختار على حسب اللي بتحميه.',
      '<b>Takeaway:</b> The difference is not speed, it is scope. A VPN covers the whole device and a proxy covers one application, so choose by what you are protecting.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'wifi-csmaca', num: 77, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 9a12 12 0 0 1 16 0M7 12.5a8 8 0 0 1 10 0M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1.4"/></svg>',
  title: { ar: 'الواي فاي مش بيسمع التصادم، بيحاول يتجنّبه', en: 'Wi-Fi cannot hear collisions, so it avoids them' },
  subtitle: { ar: 'CSMA/CA والعقدة المخفية', en: 'CSMA/CA and the hidden node' },
  card: { ar: 'في اللاسلكي الجهاز مش بيقدر يسمع وهو بيبعت، فبيحجز الخط بالكلام قبل الإرسال. المشكلة: جهازين مش سامعين بعض.', en: 'A radio cannot listen while it transmits, so it reserves the channel by speaking first. The problem is two devices that cannot hear each other.' },
  fact: {
    ar: 'CSMA/CA: الجهاز بيسمع، ولو الخط فاضي بيستنى مدة عشوائية (backoff) وبعدين يبعت. المستقبل بيرد بـACK فورًا — لو مجاش، يبقى تصادم. عشان يقلل التصادم بيستخدم RTS/CTS: المرسل بيطلب إذن (RTS)، والـAP بيرد بـCTS، وكل الأجهزة السامعة بتسكت للمدة المعلنة. العقدة المخفية: جهازين بعيدين عن بعض بس قريبين من الـAP — مش بيسمعوا بعض فيتصادموا عند الـAP. RTS/CTS بيحلّها لأن الـCTS جاي من الـAP وبيسمعه الاتنين.',
    en: 'CSMA/CA: a station listens, waits a random backoff if the channel is free, then transmits, and the receiver acknowledges immediately; no acknowledgement means a collision. To cut collisions further it uses RTS/CTS: the sender asks permission, the access point answers with CTS, and every station that hears it stays quiet for the announced duration. The hidden node problem is two stations that cannot hear each other but both reach the access point, so they collide there. RTS/CTS fixes it, because the CTS comes from the access point and both of them hear that.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل RTS/CTS وشوف التصادمات بتنزل مع العقدة المخفية.',
    en: '<b>Try this:</b> turn RTS/CTS on and collisions drop even with a hidden node.'
  },
  schematic: true,
  source: { label: 'IEEE 802.11-2020 §10.3 (DCF, RTS/CTS)', url: 'https://en.wikipedia.org/wiki/Carrier-sense_multiple_access_with_collision_avoidance' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var rts = false, hidden = true;

    var mColl = api.metric({ label: { ar: 'تصادمات', en: 'Collisions' } });
    var mOver = api.metric({ label: { ar: 'حِمل تحكم', en: 'Control overhead' }, unit: '%' });
    var mThr = api.metric({ label: { ar: 'الإنتاجية', en: 'Throughput' }, unit: '%' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var cx = w * 0.5, cy = h * 0.44;
      NET.dev(ctx, cx, cy, 'ap', { r: 16, color: '#37d6c2', label: 'AP' });
      var A = { x: w * 0.20, y: cy }, B = { x: w * 0.80, y: cy };
      NET.dev(ctx, A.x, A.y, 'laptop', { r: 12, color: '#4aa8e0', label: 'A' });
      NET.dev(ctx, B.x, B.y, 'laptop', { r: 12, color: '#9a8cf8', label: 'B' });
      NET.link(ctx, A.x + 14, A.y, cx - 18, cy, { color: 'rgba(74,168,224,.6)' });
      NET.link(ctx, B.x - 14, B.y, cx + 18, cy, { color: 'rgba(154,140,248,.6)' });
      if (hidden) {
        NET.text(ctx, api.t('A و B مش سامعين بعض', 'A and B cannot hear each other'), cx, cy + 46,
          { size: 9.5, align: 'center', color: '#ef6472' });
      }
      if (rts) {
        NET.pkt(ctx, (A.x + cx) / 2, cy - 22, 'RTS', { color: '#f7b23f', w: 32, h: 14 });
        NET.pkt(ctx, (cx + B.x) / 2, cy - 22, 'CTS', { color: '#5bd97a', w: 32, h: 14 });
        NET.text(ctx, api.t('الـCTS بيسمعه الاتنين', 'both hear the CTS'), cx, cy - 40,
          { size: 9.5, align: 'center', color: '#5bd97a' });
      }
      NET.text(ctx, rts ? api.t('حجز قبل الإرسال', 'reserve before sending') : api.t('سمع وانتظار عشوائي', 'listen and random backoff'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: rts ? '#5bd97a' : '#f7b23f' });

      var coll = hidden && !rts ? 18 : rts ? 2 : 6;
      mColl.set(String(coll));
      mOver.set(rts ? '12' : '4');
      mThr.set(String(100 - coll * 3 - (rts ? 6 : 0)));
      mState.set(hidden && !rts ? api.t('عقدة مخفية', 'hidden node') : api.t('مستقر', 'stable'));
      fld.set([
        { k: 'RTS/CTS', v: rts ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: api.t('عقدة مخفية', 'hidden node'), v: hidden ? api.t('نعم', 'yes') : api.t('لأ', 'no') },
        { k: api.t('تصادمات', 'collisions'), v: String(coll) },
        { k: 'ACK', v: api.t('إجباري', 'mandatory') }
      ], api.t('الوضع', 'state'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'RTS/CTS', en: 'RTS/CTS' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { rts = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'عقدة مخفية', en: 'Hidden node' }, value: true,
      onLabel: { ar: 'فيه', en: 'present' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { hidden = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> اللاسلكي بيحوّل «اسمع قبل ما تتكلم» لـ«احجز قبل ما تتكلم». والعقدة المخفية هي السبب الحقيقي وراء RTS/CTS.',
      '<b>Takeaway:</b> Wireless turns "listen before you talk" into "reserve before you talk", and the hidden node is the real reason RTS/CTS exists.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'wifi-channels', num: 78, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 16c2-6 4-6 6 0s4 6 6 0 4-6 6 0"/></svg>',
  title: { ar: 'ليه الشبكة بتضعف في العمارة', en: 'Why the network dies in a building' },
  subtitle: { ar: 'قنوات 2.4 و5 جيجاهرتز', en: '2.4 and 5 GHz channels' },
  card: { ar: 'في 2.4 جيجاهرتز القنوات بتتراكب، وفيه 3 قنوات بس غير متداخلة. في 5 جيجاهرتز فيه قنوات أكتر ومساحة أوسع.', en: 'In 2.4 GHz the channels overlap and only three do not, while 5 GHz offers far more non-overlapping channels and wider space.' },
  fact: {
    ar: '2.4 جيجاهرتز: القنوات من 1 لـ14، كل قناة عرضها 20 ميجاهرتز لكن المسافة بينها 5 ميجاهرتز — يعني القنوات 1 و2 و3 بتتراكب. غير المتداخلة: 1 و6 و11 (و14 في اليابان). 5 جيجاهرتز: قنوات أكتر، وكلها غير متداخلة تقريبًا، بس مداها أقصر وبتحتاج خط نظر أفضل. القناة العريضة (40/80/160 ميجاهرتز) بتدي سرعة أعلى بس بتاكل قنوات أكتر وبتزيد التصادم في الزحمة.',
    en: 'In 2.4 GHz the channels run from 1 to 14, each 20 MHz wide but spaced only 5 MHz apart, so 1, 2 and 3 overlap. The non-overlapping set is 1, 6 and 11. In 5 GHz there are many more channels and they do not overlap, at the cost of shorter range and a greater need for line of sight. Wider channels at 40, 80 or 160 MHz raise throughput but consume more spectrum and collide more in crowded spaces.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك قناتك على 2 وشوف التداخل مع الجيران — وبعدين 5 جيجاهرتز.',
    en: '<b>Try this:</b> move your channel to 2 and watch the overlap with neighbours, then switch to 5 GHz.'
  },
  schematic: true,
  source: { label: 'IEEE 802.11-2020 §17 (2.4 GHz), §19 (5 GHz)', url: 'https://en.wikipedia.org/wiki/List_of_WLAN_channels' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var band = '24', ch = 6;

    var mOverlap = api.metric({ label: { ar: 'تداخل', en: 'Overlap' } });
    var mWidth = api.metric({ label: { ar: 'العرض', en: 'Width' }, unit: 'MHz' });
    var mSpeed = api.metric({ label: { ar: 'السرعة', en: 'Max rate' }, unit: 'Mbps' });
    var mClean = api.metric({ label: { ar: 'قنوات نظيفة', en: 'Clean channels' } });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var is24 = band === '24';
      var count = is24 ? 13 : 19;
      var step = (w - 60) / count;
      var neighbours = is24 ? [1, 4, 8, 11] : [36, 44, 52];
      var myCh = is24 ? ch : 36;

      NET.text(ctx, is24 ? '2.4 GHz · 13 ' + api.t('قناة', 'channels') : '5 GHz · ' + api.t('قنوات أكتر', 'more channels'),
        24, 22, { size: 10.5, color: '#37d6c2' });

      for (var i = 0; i < count; i++) {
        var c = is24 ? i + 1 : 36 + i * 4;
        var x = 30 + i * step;
        // شكل القناة كقوس
        var dist = Math.abs(c - myCh);
        var overlap = is24 ? Math.max(0, 1 - dist / 5) : (c === myCh ? 1 : 0);
        var col = c === myCh ? '#37d6c2' : overlap > 0.2 ? 'rgba(239,100,114,.7)' : 'rgba(147,166,192,.45)';
        ctx.beginPath();
        ctx.moveTo(x - step * 0.9, h * 0.58);
        ctx.quadraticCurveTo(x, h * 0.30, x + step * 0.9, h * 0.58);
        ctx.strokeStyle = col; ctx.lineWidth = c === myCh ? 2.4 : 1.4; ctx.stroke();
        NET.text(ctx, String(c), x, h * 0.66, { size: 8, align: 'center', color: col, mono: true });
      }

      var ov = 0;
      neighbours.forEach(function (n) { var d = Math.abs(n - myCh); if (is24 && d < 5) ov += (5 - d) / 5 * 100; });
      NET.text(ctx, api.t('الجيران', 'neighbours') + ': ' + neighbours.join(', '), 24, h * 0.82, { size: 9, color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, api.t('قناتك', 'your channel') + ': ' + myCh, w - 24, h * 0.82, { size: 9, align: 'right', color: '#37d6c2' });

      mOverlap.set(ov.toFixed(0) + '%');
      mWidth.set(is24 ? '20' : '80');
      mSpeed.set(is24 ? '600' : '2400');
      mClean.set(is24 ? '3' : '25');
      fld.set([
        { k: api.t('النطاق', 'band'), v: is24 ? '2.4 GHz' : '5 GHz' },
        { k: api.t('القناة', 'channel'), v: String(myCh) },
        { k: api.t('العرض', 'width'), v: is24 ? '20 MHz' : '80 MHz' },
        { k: api.t('تداخل', 'overlap'), v: ov.toFixed(0) + '%' }
      ], api.t('القناة', 'channel'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'النطاق', en: 'Band' },
      options: [{ value: '24', label: '2.4 GHz' }, { value: '5', label: '5 GHz' }],
      value: '24', onchange: function (v) { band = v; ch = v === '24' ? 6 : 36; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'القناة', en: 'Channel' }, min: 1, max: 13, step: 1, value: 6,
      oninput: function (v) { ch = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> في 2.4 فيه 3 قنوات بس غير متداخلة، فالتزاحم مش مشكلة إعداد. 5 جيجاهرتز بيحلّ التزاحم بس بيقصّر المدى.',
      '<b>Takeaway:</b> 2.4 GHz has only three non-overlapping channels, so congestion is not a configuration mistake. 5 GHz solves congestion and shortens range.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'wpa2', num: 79, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 11a10 10 0 0 1 14 0" /><path d="M8 14a6 6 0 0 1 8 0"/><rect x="9.5" y="16" width="5" height="4" rx="1"/></svg>',
  title: { ar: 'كلمة السر مش بتتقال على الهوا', en: 'The password never crosses the air' },
  subtitle: { ar: 'مصافحة WPA2 الرباعية', en: 'The WPA2 four-way handshake' },
  card: { ar: 'الاتنين بيثبتوا إنهم عارفين كلمة السر من غير ما يبعتوها: كل واحد بيبعت قيمة مشتقة، والاتفاق بيتم على مفتاح جلسة.', en: 'Both sides prove they know the password without sending it: each sends a derived value, and they settle on a session key.' },
  fact: {
    ar: 'WPA2-PSK: كلمة السر + اسم الشبكة (SSID) بيتحوّلوا لمفتاح رئيسي (PMK) بـPBKDF2 بـ4096 دورة. المصافحة الرباعية: (1) الـAP بيبعت رقم عشوائي (ANonce)، (2) الجهاز يبعت SNonce + رمز مصادقة (MIC)، (3) الـAP يبعت مفتاح الجلسة (GTK) مؤمّن، (4) الجهاز يأكّد. المفتاح الفعلي للتشفير (PTK) بيتحسب من الاتنين ومن عناوين MAC. الهجوم: التقاط المصافحة ومحاولة تخمين كلمة السر offline — ولهذا كلمة سر قصيرة = مكسورة، وWPA3 بيمنع ده بـSAE.',
    en: 'WPA2-PSK derives a pairwise master key from the passphrase and the network name through 4096 rounds of PBKDF2. The four-way handshake then runs: the access point sends a random nonce, the client returns its own nonce plus a message integrity check, the access point delivers the group key encrypted, and the client confirms. The actual encryption key is derived from both nonces and both MAC addresses. The known attack is capturing the handshake and guessing the passphrase offline, which is why a short passphrase falls and why WPA3 replaces this with SAE.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خطوة خطوة وشوف إيه اللي بيتبعت فعلًا — مفيش كلمة سر في أي رسالة.',
    en: '<b>Try this:</b> step through and look at what actually travels: the passphrase is in none of the messages.'
  },
  schematic: true,
  source: { label: 'IEEE 802.11i-2004 (WPA2), RFC 2898 (PBKDF2), WPA3 SAE', url: 'https://en.wikipedia.org/wiki/IEEE_802.11i-2004' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var step = 0, weak = true;

    var mState = api.metric({ label: { ar: 'الخطوة', en: 'Step' }, unit: '' });
    var mSent = api.metric({ label: { ar: 'اللي بيتبعت', en: 'On the air' }, unit: '' });
    var mCrack = api.metric({ label: { ar: 'تخمين', en: 'Offline guess' }, unit: '' });
    var mKey = api.metric({ label: { ar: 'المفتاح', en: 'Session key' }, unit: '' });
    var fld = api.fields();

    var MSGS = [
      { d: 1, t: 'ANonce', n: api.t('رقم عشوائي من الـAP', 'random nonce from the AP') },
      { d: -1, t: 'SNonce + MIC', n: api.t('رقم الجهاز + إثبات', 'client nonce plus proof') },
      { d: 1, t: 'GTK (encrypted)', n: api.t('مفتاح المجموعة مشفّر', 'group key, encrypted') },
      { d: -1, t: 'ACK', n: api.t('تأكيد', 'confirmation') }
    ];

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var xc = w * 0.22, xs = w * 0.78, y0 = 32, y1 = h - 30;
      NET.dev(ctx, xc, y0, 'laptop', { r: 13, color: '#37d6c2', label: api.t('جهاز', 'client') });
      NET.dev(ctx, xs, y0, 'ap', { r: 13, color: '#f7b23f', label: 'AP' });
      ctx.strokeStyle = 'rgba(120,160,200,.3)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xc, y0 + 20); ctx.lineTo(xc, y1); ctx.moveTo(xs, y0 + 20); ctx.lineTo(xs, y1); ctx.stroke();

      MSGS.forEach(function (m, i) {
        if (i >= step) return;
        var y = y0 + 40 + i * ((y1 - y0 - 50) / 4);
        var f = m.d > 0 ? xs : xc, t = m.d > 0 ? xc : xs;
        NET.arrow(ctx, f + (m.d > 0 ? -6 : 6), y, t + (m.d > 0 ? 6 : -6), y, { color: '#9a8cf8', width: 2 });
        NET.text(ctx, m.t, (xc + xs) / 2, y - 7, { size: 9.5, align: 'center', color: '#9a8cf8', mono: true });
        NET.text(ctx, api.pick(m.n), (xc + xs) / 2, y + 13, { size: 8.5, align: 'center', color: 'rgba(147,166,192,.85)' });
      });

      NET.text(ctx, step >= 4 ? api.t('مفتاح الجلسة اتولد — التشفير بدأ', 'session key derived — encryption starts')
        : api.t('المصافحة', 'handshake'), w / 2, h - 10, { size: 10.5, align: 'center', color: step >= 4 ? '#5bd97a' : '#e8f0fa' });
      NET.text(ctx, weak ? api.t('كلمة سر قصيرة = تخمين offline ممكن', 'short passphrase = offline guessing') : api.t('كلمة سر طويلة = تخمين مكلف', 'long passphrase = expensive guessing'),
        w / 2, h - 28, { size: 9.5, align: 'center', color: weak ? '#ef6472' : '#5bd97a' });

      mState.set(String(step));
      mSent.set(step >= 2 ? 'MIC' : 'nonce');
      mCrack.set(weak ? api.t('ممكن', 'possible') : api.t('مكلف', 'costly'));
      mKey.set(step >= 4 ? 'PTK' : '—');
      fld.set([
        { k: 'SSID', v: 'MyNet' },
        { k: 'PMK', v: 'PBKDF2(pass, ssid, 4096)' },
        { k: 'PTK', v: step >= 4 ? api.t('مشتق', 'derived') : '—' },
        { k: api.t('كلمة السر', 'passphrase'), v: api.t('مش بتبعت', 'never sent') }
      ], api.t('المصافحة', 'handshake'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'الخطوة التالية', en: 'Next message' },
      onclick: function () { step = Math.min(4, step + 1); draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'كلمة السر', en: 'Passphrase' }, value: true,
      onLabel: { ar: 'قصيرة', en: 'short' }, offLabel: { ar: 'طويلة', en: 'long' },
      onchange: function (v) { weak = v; draw(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'إعادة', en: 'Reset' }, ghost: true, onclick: function () { step = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المصافحة مش بتسرّب كلمة السر، بس بتحفظ إثبات. اللي بيكسر WPA2 هو كلمة سر ضعيفة + تخمين خارج الشبكة — ولهذا طول الكلمة أهم من أي إعداد.',
      '<b>Takeaway:</b> The handshake leaks no passphrase, it only carries proof. What breaks WPA2 is a weak passphrase and offline guessing, which is why length matters more than any setting.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'vlan-trunk', num: 80, category: 'edge',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="8" width="6" height="8" rx="1"/><rect x="15" y="8" width="6" height="8" rx="1"/><path d="M9 12h6"/><path d="M11 9.5h2M11 14.5h2" opacity=".5"/></svg>',
  title: { ar: 'اتنين شبكات على كابل واحد', en: 'Two networks on one cable' },
  subtitle: { ar: 'وسم 802.1Q والترنك', en: '802.1Q tagging and trunks' },
  card: { ar: 'منفذ الترنك بيحمل إطارات من شبكات مختلفة، وكل إطار بياخد وسم 4 بايت بيقول هو تابع لأنهي شبكة.', en: 'A trunk port carries frames from several networks, each with a 4-byte tag saying which one it belongs to.' },
  fact: {
    ar: 'وسم 802.1Q 4 بايت بيتحط بعد عنوان المصدر: 2 بايت TPID (0x8100) و2 بايت TCI فيها أولوية 3 بت وDEI بت واحد وVLAN ID 12 بت (حتى 4094 VLAN). منفذ Access بيشيل الوسم وبيحطه على شبكة واحدة؛ منفذ Trunk بيحمل الوسم. المنفذ الأصلي (native VLAN) بيمشي بدون وسم — ولو الطرفين مختلفين، الإطارات بتنزل على الشبكة الغلط. ده أشهر خطأ وأخطر مشكلة أمنية في الـVLAN.',
    en: 'The 802.1Q tag is four bytes inserted after the source address: a two-byte TPID of 0x8100 and a two-byte TCI holding a 3-bit priority, one DEI bit and a 12-bit VLAN ID for up to 4094 VLANs. An access port strips the tag and belongs to one network; a trunk carries the tags. The native VLAN travels untagged, and if the two ends disagree the frames land on the wrong network, which is both the classic misconfiguration and a real security hole.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر native VLAN على طرف واحد وشوف الإطارات بتنزل على الشبكة الغلط.',
    en: '<b>Try this:</b> change the native VLAN on one end and watch frames land on the wrong network.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1Q-2018 §9 (tag format), §6 (VLAN membership)', url: 'https://en.wikipedia.org/wiki/IEEE_802.1Q' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var vlanA = 10, vlanB = 20, nativeA = 1, nativeB = 1;
    var mismatch = false;

    var mTag = api.metric({ label: { ar: 'الوسم', en: 'Tag' }, unit: 'B' });
    var mVlan = api.metric({ label: { ar: 'VLAN', en: 'VLAN' }, unit: '' });
    var mNative = api.metric({ label: { ar: 'native', en: 'native' }, unit: '' });
    var mLeak = api.metric({ label: { ar: 'تسريب', en: 'Leak' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.36;
      NET.dev(ctx, 60, y, 'switch', { r: 16, color: '#37d6c2', label: 'SW1' });
      NET.dev(ctx, w - 60, y, 'switch', { r: 16, color: '#f7b23f', label: 'SW2' });
      NET.link(ctx, 78, y, w - 78, y, { color: 'rgba(120,160,200,.5)', width: 2 });

      // إطارين على الترنك: واحد VLAN 10 وواحد VLAN 20
      NET.pkt(ctx, w * 0.36, y - 24, 'VID ' + vlanA, { color: '#37d6c2', w: 56, h: 15 });
      NET.pkt(ctx, w * 0.64, y - 24, 'VID ' + vlanB, { color: '#f7b23f', w: 56, h: 15 });

      // إطار بدون وسم (native) — بيتحوّل للشبكة الغلط لو الطرفين مختلفين
      if (mismatch) {
        NET.pkt(ctx, w * 0.5, y + 26, api.t('بدون وسم', 'untagged'), { color: '#ef6472', w: 74, h: 15 });
        NET.text(ctx, api.t('الطرفين مش متفقين على native VLAN → الإطار نزل على الشبكة الغلط', 'the ends disagree on the native VLAN → the frame lands on the wrong network'),
          w / 2, h - 12, { size: 9.5, align: 'center', color: '#ef6472' });
      } else {
        NET.text(ctx, api.t('الترنك بيحمل الوسوم، والـaccess بيشيلها', 'the trunk carries tags, access ports strip them'),
          w / 2, h - 12, { size: 10, align: 'center', color: '#5bd97a' });
      }

      mTag.set('4');
      mVlan.set(vlanA + ' / ' + vlanB);
      mNative.set(nativeA + ' / ' + nativeB);
      mLeak.set(mismatch ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      fld.set([
        { k: 'TPID', v: '0x8100' },
        { k: 'VLAN ID', v: vlanA + ', ' + vlanB + ' (12-bit, max 4094)' },
        { k: 'native A', v: String(nativeA) },
        { k: 'native B', v: String(nativeB) }
      ], api.t('الوسم', 'the tag'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'VLAN الأولى', en: 'VLAN A' }, min: 1, max: 100, step: 1, value: vlanA,
      oninput: function (v) { vlanA = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'VLAN الثانية', en: 'VLAN B' }, min: 1, max: 100, step: 1, value: vlanB,
      oninput: function (v) { vlanB = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'اختلاف native VLAN', en: 'Native VLAN mismatch' }, value: false,
      onLabel: { ar: 'مختلف', en: 'mismatched' }, offLabel: { ar: 'متطابق', en: 'matched' },
      onchange: function (v) { mismatch = v; nativeB = v ? 99 : nativeA; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الوسم 4 بايت بس، وهو اللي بيفصل شبكتين على كابل واحد. وأي اختلاف في native VLAN بيخلط الشبكتين — مشكلة إعداد ومشكلة أمن في نفس الوقت.',
      '<b>Takeaway:</b> The tag is only four bytes and it keeps two networks apart on one cable. A native VLAN mismatch merges them, which is a configuration fault and a security hole at once.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'stp', num: 81, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="5" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M11 7L6 16M13 7l5 9M7 18h10" opacity=".7"/><path d="M12 16l2 4" stroke-dasharray="2 2"/></svg>',
  title: { ar: 'حلقة في السويتشات = كارثة', en: 'A loop between switches is a disaster' },
  subtitle: { ar: 'شجرة الامتداد STP', en: 'Spanning tree' },
  card: { ar: 'سويتشين متوصلين بكابلين بيعملوا حلقة، وإطار بث بيلف للأبد. STP بيقفل أحد الكابلين منطقيًا ويخليه احتياطي.', en: 'Two switches joined by two cables form a loop, and a broadcast circles forever. STP blocks one of the links logically and keeps it as a spare.' },
  fact: {
    ar: 'بدون STP، إطار بث بيدخل الحلقة وبيتكرر كل لفة، ونسخه بتتضاعف لحد ما الشبكة تقع (broadcast storm). STP (IEEE 802.1D) بيختار سويتش «جذر» (أقل bridge ID = أولوية + MAC)، وكل سويتش بيحسب أقصر مسار للجذر، وبعدين بيقفل المنافذ اللي مش على المسار (blocking). RSTP (802.1w) بيسرّع التقارب من 30-50 ثانية لثواني. BPDU Guard بيمنع منافذ الأجهزة من إنها تشارك في STP — وده مهم أمنيًا.',
    en: 'Without STP a broadcast entering a loop is repeated on every pass and the copies multiply until the network falls over, which is a broadcast storm. STP per IEEE 802.1D elects a root bridge by lowest bridge ID, priority plus MAC, has every switch compute the shortest path to it, and blocks the ports that are not on that path. RSTP speeds convergence from 30 or 50 seconds down to a couple. BPDU Guard stops access ports from joining the topology, which matters for security.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل STP وشوف البث بيتضاعف لحد ما الشبكة تقع، وبعدين رجّعه.',
    en: '<b>Try this:</b> turn STP off and watch the broadcast multiply until the network falls over, then turn it back on.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1D (STP), IEEE 802.1w (RSTP)', url: 'https://en.wikipedia.org/wiki/Spanning_Tree_Protocol' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var stp = true, loops = 0;

    var mBlocked = api.metric({ label: { ar: 'منافذ مقفولة', en: 'Blocked ports' } });
    var mCopies = api.metric({ label: { ar: 'نسخ البث', en: 'Broadcast copies' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mRoot = api.metric({ label: { ar: 'الجذر', en: 'Root' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var A = { x: w * 0.25, y: h * 0.30 }, B = { x: w * 0.75, y: h * 0.30 };
      var C = { x: w * 0.25, y: h * 0.72 }, D = { x: w * 0.75, y: h * 0.72 };
      NET.link(ctx, A.x + 16, A.y, B.x - 16, B.y, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.link(ctx, C.x + 16, C.y, D.x - 16, D.y, { color: stp ? 'rgba(239,100,114,.5)' : 'rgba(120,160,200,.5)', width: 2, dash: stp ? [5, 4] : null });
      NET.link(ctx, A.x, A.y + 18, C.x, C.y - 18, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.link(ctx, B.x, B.y + 18, D.x, D.y - 18, { color: 'rgba(120,160,200,.5)', width: 2 });
      NET.dev(ctx, A.x, A.y, 'switch', { r: 15, color: '#37d6c2', label: 'SW1' });
      NET.dev(ctx, B.x, B.y, 'switch', { r: 15, color: '#f7b23f', label: 'SW2' });
      NET.dev(ctx, C.x, C.y, 'switch', { r: 15, color: '#9a8cf8', label: 'SW3' });
      NET.dev(ctx, D.x, D.y, 'switch', { r: 15, color: '#4aa8e0', label: 'SW4' });

      if (stp) {
        NET.text(ctx, api.t('STP قافل الوصلة السفلية', 'STP has blocked the lower link'), w / 2, h * 0.52,
          { size: 9.5, align: 'center', color: '#ef6472' });
      } else {
        for (var i = 0; i < 5; i++) {
          var a = i * 1.3 + loops * 0.2;
          var px = w / 2 + Math.cos(a) * 60, py = h / 2 + Math.sin(a) * 40;
          NET.pkt(ctx, px, py, api.t('بث', 'bcast'), { color: '#ef6472', w: 44, h: 14, glow: false });
        }
        NET.text(ctx, api.t('بث بيلف بلا نهاية', 'broadcast circling forever'), w / 2, h - 10,
          { size: 10.5, align: 'center', color: '#ef6472' });
      }

      mBlocked.set(stp ? '1' : '0');
      mCopies.set(stp ? '4' : String(4 * (1 + Math.floor(loops / 4))));
      mState.set(stp ? api.t('مستقرة', 'stable') : api.t('عاصفة', 'storm'));
      mRoot.set('SW1 (32768)');
      fld.set([
        { k: api.t('الجذر', 'root'), v: 'SW1' },
        { k: 'bridge ID', v: '32768 + MAC' },
        { k: api.t('المنافذ المقفولة', 'blocked'), v: stp ? 'SW3-D port' : '—' },
        { k: api.t('التقارب', 'convergence'), v: stp ? '30-50 s (RSTP: 2 s)' : '—' }
      ], api.t('الطوبولوجيا', 'topology'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'شجرة الامتداد', en: 'Spanning tree' }, value: true,
      onLabel: { ar: 'مفعّلة', en: 'on' }, offLabel: { ar: 'مقفولة', en: 'off' },
      onchange: function (v) { stp = v; loops = 0; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الحلقة مش «سوء استخدام»، هي نتيجة طبيعية لتوصيل احتياطي. STP بيحوّل التكرار من خطر لاحتياطي — بس بثمن منفذ مقفول.',
      '<b>Takeaway:</b> A loop is not misuse, it is what redundancy looks like when cabled. STP turns duplication from a hazard into a spare, at the price of a blocked port.'));
    st.setDraw(draw);
    api.anim(function () { if (!stp) { loops++; if (loops % 20 === 0) draw(); } });
  }
});
LAB.define({
  id: 'broadcast-storm', num: 82, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="2"/><circle cx="12" cy="12" r="6" opacity=".6"/><circle cx="12" cy="12" r="9" opacity=".3"/></svg>',
  title: { ar: 'عاصفة بث: الشبكة بتقتل نفسها', en: 'A broadcast storm: the network drowns itself' },
  subtitle: { ar: 'تضاعف البث', en: 'Broadcast amplification' },
  card: { ar: 'إطار بث واحد في شبكة بها حلقة بيتحول لملايين الإطارات في ثواني. المؤشرات: لمبات المنافذ بتعمل وميض سريع وثابت، والـCPU على 100%.', en: 'One broadcast frame in a looped network becomes millions of frames in seconds. The symptoms are all port lights flashing hard and switch CPU at 100%.' },
  fact: {
    ar: 'البث بيتضاعف لأن كل سويتش بيعيد إرساله على كل منفذ ما عدا الداخل، فالحلقة بتخلي النسخ تتضاعف: 1 ← 2 ← 4 ← 8 … لحد ما السعة تخلص. في ثواني، شبكة 100 ميجابت بتغرق. الحماية: STP (أول دفاع)، storm control (حد أقصى لنسبة البث على المنفذ)، BPDU Guard، وعزل المنافذ. التشخيص: مراقبة نسبة البث، والبحث عن السويتش اللي فيه منفذين متصلين بنفس الجزء.',
    en: 'Broadcasts multiply because each switch repeats them on every port but the one they arrived on, so a loop doubles the copies: one, two, four, eight, until the capacity is gone. A 100 Mbps network drowns in seconds. The defences are STP as the first line, storm control as a per-port broadcast ceiling, BPDU Guard, and port isolation. Diagnosis means watching the broadcast rate and finding the switch with two ports on the same segment.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل العاصفة وشوف الإطارات في الثانية، وبعدين فعّل storm control.',
    en: '<b>Try this:</b> start the storm and watch the frame rate, then switch storm control on.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1D §4 (forwarding), vendor storm-control behaviour', url: 'https://en.wikipedia.org/wiki/Broadcast_radiation' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var storm = false, control = false, frames = 0;

    var mRate = api.metric({ label: { ar: 'إطار/ث', en: 'Frames/s' } });
    var mLoad = api.metric({ label: { ar: 'حمل', en: 'Load' }, unit: '%' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mCpu = api.metric({ label: { ar: 'CPU السويتش', en: 'Switch CPU' }, unit: '%' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.42, x0 = 60, x1 = w - 60;
      NET.dev(ctx, x0, y, 'host', { r: 13, color: '#37d6c2', label: api.t('مصدر البث', 'broadcast source') });
      NET.dev(ctx, x1, y, 'switch', { r: 16, color: storm && !control ? '#ef6472' : '#f7b23f', label: 'SW' });
      NET.link(ctx, x0 + 16, y, x1 - 18, y, { color: storm ? 'rgba(239,100,114,.8)' : 'rgba(120,160,200,.4)', width: storm ? 2.4 : 1.4 });

      var n = storm ? (control ? 6 : 40) : 1;
      for (var i = 0; i < Math.min(n, 40); i++) {
        var px = x0 + 30 + (x1 - x0 - 60) * ((i % 20) / 20);
        var py = y - 30 + (i > 19 ? 22 : 0);
        NET.pkt(ctx, px, py, '▪', { color: storm ? '#ef6472' : '#5bd97a', w: 9, h: 9, glow: false });
      }
      NET.text(ctx, !storm ? api.t('بث عادي', 'normal broadcast') : control ? api.t('storm control بيحدّ النسبة', 'storm control caps the rate')
        : api.t('عاصفة: كل منفذ بيبعت للكل', 'storm: every port to every port'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: !storm ? '#5bd97a' : control ? '#f7b23f' : '#ef6472' });

      var rate = storm ? (control ? 2000 : 500000) : 50;
      mRate.set(rate.toLocaleString('en-US'));
      mLoad.set(storm ? (control ? '2' : '100') : '1');
      mState.set(!storm ? api.t('سليم', 'healthy') : control ? api.t('محدود', 'capped') : api.t('غرق', 'drowned'));
      mCpu.set(storm && !control ? '100' : '8');
      fld.set([
        { k: api.t('البث', 'broadcast rate'), v: rate + ' fps' },
        { k: 'storm control', v: control ? api.t('مفعّل', 'on') : api.t('مقفول', 'off') },
        { k: 'STP', v: api.t('مفعّل', 'on') },
        { k: api.t('الحد', 'limit'), v: '1% of line rate' }
      ], api.t('الشبكة', 'network'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'عاصفة بث', en: 'Broadcast storm' }, value: false,
      onLabel: { ar: 'شغّالة', en: 'running' }, offLabel: { ar: 'ساكنة', en: 'quiet' },
      onchange: function (v) { storm = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Storm control', en: 'Storm control' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { control = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> العاصفة مش عطل في جهاز، هي خاصية في التصميم. الحل مش «اعمل restart»، الحل إنك تكسر الحلقة أو تحدد سقف للبث.',
      '<b>Takeaway:</b> A storm is not a broken device, it is a property of the design. The fix is not a restart, it is breaking the loop or capping the broadcast rate.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'lacp', num: 83, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8h16M4 12h16M4 16h16"/><path d="M9 4v16" opacity=".4"/></svg>',
  title: { ar: 'أربع كابلات، خط واحد منطقي', en: 'Four cables, one logical link' },
  subtitle: { ar: 'تجميع الوصلات LACP', en: 'Link aggregation with LACP' },
  card: { ar: 'تجميع كابلين أو أكتر بيدّي سعة أعلى وتحمّل للأعطال — بس التوزيع بالتدفق، فالاتصال الواحد مش بيبقى أسرع.', en: 'Bonding two or more cables adds capacity and survives a failure, but the split is per flow, so a single connection is not faster.' },
  fact: {
    ar: 'LACP (IEEE 802.3ad / 802.1AX) بيتفق بين الطرفين على تجميع منافذ في مجموعة (LAG). السعة الإجمالية بتزيد، ولو كابل وقع الباقي بيكمّل. لكن التوزيع بيستخدم هاش على عناوين MAC/IP والمنفذ — يعني اتصال TCP واحد بيمشي على كابل واحد، فسرعته زي سرعة الكابل. عشان تستفيد، لازم تدفقات متعددة (نسخ احتياطي متوازي، عملاء كتير). كل الأطراف لازم تتظبط بنفس الإعداد، وإلا STP هيقفل الوصلات.',
    en: 'LACP, standardized in 802.3ad and now 802.1AX, negotiates bundling several ports into one link aggregation group. Total capacity rises and a failed cable leaves the rest working. Distribution hashes addresses and ports, though, so a single TCP connection stays on one cable and runs at that cable\'s speed. To benefit you need many flows, as with parallel backups or many clients. Both ends must be configured identically or STP will block the extra links.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الكابلات وشوف السعة، وبعدين شوف اتصال واحد بياخد كام.',
    en: '<b>Try this:</b> add cables and watch the capacity, then see what a single connection gets.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1AX (link aggregation), IEEE 802.3ad', url: 'https://en.wikipedia.org/wiki/Link_aggregation' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var cables = 2, down = false, flows = 8;

    var mCap = api.metric({ label: { ar: 'السعة', en: 'Capacity' }, unit: 'Gbps' });
    var mSingle = api.metric({ label: { ar: 'اتصال واحد', en: 'One flow' }, unit: 'Gbps' });
    var mUsed = api.metric({ label: { ar: 'الكابلات', en: 'Active links' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.44, x0 = 70, x1 = w - 70;
      NET.dev(ctx, x0, y, 'switch', { r: 16, color: '#37d6c2', label: 'SW1' });
      NET.dev(ctx, x1, y, 'switch', { r: 16, color: '#f7b23f', label: 'SW2' });
      var active = down ? cables - 1 : cables;
      for (var i = 0; i < cables; i++) {
        var oy = (i - (cables - 1) / 2) * 14;
        var broken = down && i === cables - 1;
        NET.link(ctx, x0 + 18, y + oy, x1 - 18, y + oy, {
          color: broken ? 'rgba(239,100,114,.5)' : 'rgba(55,214,194,.65)',
          width: broken ? 1.2 : 2, dash: broken ? [4, 4] : null
        });
      }
      NET.text(ctx, active + ' × 1 Gbps', w / 2, y - 40, { size: 12, align: 'center', color: '#37d6c2' });
      NET.text(ctx, down ? api.t('كابل وقع — الباقي شغّال', 'one cable down — the rest carry on')
        : api.t('كل الكابلات شغّالة', 'all cables active'),
        w / 2, h - 12, { size: 10.5, align: 'center', color: down ? '#f7b23f' : '#5bd97a' });

      mCap.set(String(active));
      mSingle.set('1');
      mUsed.set(String(active));
      mState.set(down ? api.t('متدهور', 'degraded') : api.t('سليم', 'healthy'));
      fld.set([
        { k: api.t('الكابلات', 'cables'), v: String(cables) },
        { k: api.t('النشط', 'active'), v: String(active) },
        { k: 'LACP', v: 'active' },
        { k: api.t('التوزيع', 'hashing'), v: 'L3/L4' },
        { k: api.t('تدفقات', 'flows'), v: String(flows) }
      ], api.t('التجميع', 'the bundle'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'عدد الكابلات', en: 'Cables' }, min: 2, max: 4, step: 1, value: cables,
      oninput: function (v) { cables = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'عدد التدفقات', en: 'Flows' }, min: 1, max: 16, step: 1, value: flows,
      oninput: function (v) { flows = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'كابل واقع', en: 'Cable failure' }, value: false,
      onLabel: { ar: 'وقع', en: 'down' }, offLabel: { ar: 'سليم', en: 'up' },
      onchange: function (v) { down = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التجميع بيوسّع الطريق مش بيقصّره. اتصال واحد بيمشي على كابل واحد — عشان تستفيد لازم تدفقات كتيرة.',
      '<b>Takeaway:</b> Bonding widens the road, it does not shorten it. One connection uses one cable, so the benefit needs many flows.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ping', num: 84, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h5l2-5 3 10 2-5h6"/></svg>',
  title: { ar: 'ping: أربع أرقام بتحكي القصة', en: 'ping: four numbers that tell the story' },
  subtitle: { ar: 'ICMP Echo والزمن', en: 'ICMP echo and round-trip time' },
  card: { ar: 'ping بيبعت Echo Request ويستنى Reply. الأرقام بتقول: هل فيه اتصال، قد إيه الزمن، وهل فيه تقلّب أو فقد.', en: 'ping sends an echo request and waits for a reply. The numbers say whether there is a path, how long it takes, and whether there is jitter or loss.' },
  fact: {
    ar: 'ping بيستخدم ICMP Echo Request (النوع 8) وEcho Reply (النوع 0). بيقيس زمن الرحلة (RTT) بالمللي ثانية، وبيعدّ الفقد. أرقام مفيدة: 1-5 مللي = نفس الشبكة المحلية، 10-40 = مدينة/دولة، 100-200 = قارة تانية، 200+ = أقمار صناعية أو مسافات كبيرة. الفقد أخطر من الزمن: 1% فقد بيبطّأ TCP بشكل غير متناسب. ملاحظة: كتير من السيرفرات بتحجب ICMP، فعدم الرد مش دليل على إن الجهاز مش موجود.',
    en: 'ping uses ICMP echo request type 8 and echo reply type 0, measures round-trip time in milliseconds and counts losses. Useful reference points: 1 to 5 ms is the local network, 10 to 40 ms is the same country, 100 to 200 ms is another continent, and 200 ms and up means satellite or great distance. Loss matters more than latency: one percent of loss slows TCP disproportionately. Many servers block ICMP, so silence is not proof a host is down.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الفقد والتقلّب وشوف الأرقام بتتغيّر، وشوف ليه الفقد أخطر.',
    en: '<b>Try this:</b> add loss and jitter and read the numbers, and see why loss hurts more.'
  },
  schematic: true,
  source: { label: 'RFC 792 (ICMP), RFC 1122 §4.2.2', url: 'https://en.wikipedia.org/wiki/Ping_(networking_utility)' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var base = 20, jitter = 3, loss = 0, sent = 0, got = 0, samples = [];

    var mMin = api.metric({ label: { ar: 'أقل', en: 'Min' }, unit: 'ms' });
    var mAvg = api.metric({ label: { ar: 'المتوسط', en: 'Avg' }, unit: 'ms' });
    var mMax = api.metric({ label: { ar: 'أقصى', en: 'Max' }, unit: 'ms' });
    var mLoss = api.metric({ label: { ar: 'الفقد', en: 'Loss' }, unit: '%' });
    var fld = api.fields();

    function ping() {
      sent++;
      if (Math.random() * 100 >= loss) {
        got++;
        samples.push(Math.max(1, base + (Math.random() * 2 - 1) * jitter * 3));
        if (samples.length > 8) samples.shift();
      }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.32;
      NET.dev(ctx, 60, y, 'host', { r: 13, color: '#37d6c2', label: api.t('أنت', 'you') });
      NET.dev(ctx, w - 60, y, 'server', { r: 13, color: '#f7b23f', label: api.t('هدف', 'target') });
      NET.link(ctx, 76, y, w - 76, y, { color: 'rgba(120,160,200,.4)' });

      // آخر 8 قياسات كأعمدة
      var bw = (w - 80) / 8;
      samples.forEach(function (s, i) {
        var bh = Math.min(h * 0.34, s * 1.6);
        var x = 40 + i * bw;
        ctx.fillStyle = s > base * 2 ? 'rgba(239,100,114,.45)' : 'rgba(55,214,194,.45)';
        ctx.strokeStyle = s > base * 2 ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1;
        NET.rr(ctx, x + 3, h * 0.72 - bh, bw - 6, bh, 3); ctx.fill(); ctx.stroke();
        NET.text(ctx, s.toFixed(0), x + bw / 2, h * 0.72 - bh - 4, { size: 8, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      });

      NET.text(ctx, sent ? (got + ' / ' + sent + ' ' + api.t('رد', 'replies')) : api.t('اضغط ping', 'press ping'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: got === sent ? '#5bd97a' : '#f7b23f' });

      var min = samples.length ? Math.min.apply(null, samples) : 0;
      var max = samples.length ? Math.max.apply(null, samples) : 0;
      var avg = samples.length ? samples.reduce(function (a, b) { return a + b; }, 0) / samples.length : 0;
      mMin.set(min.toFixed(0));
      mAvg.set(avg.toFixed(0));
      mMax.set(max.toFixed(0));
      mLoss.set(sent ? ((sent - got) / sent * 100).toFixed(0) : '0');
      fld.set([
        { k: api.t('المرسل', 'sent'), v: String(sent) },
        { k: api.t('المستلم', 'received'), v: String(got) },
        { k: 'RTT', v: avg.toFixed(1) + ' ms' },
        { k: 'TTL', v: '64' }
      ], api.t('النتيجة', 'result'));
    }

    api.ui.button(api.panel, {
      label: { ar: 'ping', en: 'Ping' }, onclick: ping
    });
    api.ui.button(api.panel, {
      label: { ar: '٤ محاولات', en: 'Four probes' }, ghost: true,
      onclick: function () { for (var i = 0; i < 4; i++) { sent++; if (Math.random() * 100 >= loss) { got++; samples.push(Math.max(1, base + (Math.random() * 2 - 1) * jitter * 3)); if (samples.length > 8) samples.shift(); } } draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'زمن الرحلة', en: 'Base RTT' }, min: 1, max: 200, step: 1, value: base,
      format: function (v) { return v + ' ms'; }, oninput: function (v) { base = v; samples = []; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'التقلّب', en: 'Jitter' }, min: 0, max: 20, step: 1, value: jitter,
      oninput: function (v) { jitter = v; samples = []; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'الفقد', en: 'Loss' }, min: 0, max: 50, step: 1, value: loss,
      format: function (v) { return v + '%'; }, oninput: function (v) { loss = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> ping مش أداة «فيه اتصال ولا لأ» بس، هو أداة قياس. الفقد والتقلّب بيقولوا أكتر من المتوسط، وعدم الرد مش دايمًا يعني إن الجهاز ميّت.',
      '<b>Takeaway:</b> ping is not just an up-or-down check, it is a measurement. Loss and jitter say more than the average, and silence does not always mean a dead host.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'traceroute', num: 85, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18h3l3-8 3 6 3-10 4 12"/></svg>',
  title: { ar: 'فين المشكلة بالظبط على الطريق؟', en: 'Where exactly on the path is the problem?' },
  subtitle: { ar: 'قراءة traceroute', en: 'Reading a traceroute' },
  card: { ar: 'traceroute بيوريك كل قفزة وزمنها. القفزة اللي الزمن بيقفز عندها هي مكان المشكلة — أو مكان بعيد جدًا.', en: 'traceroute shows every hop and its time. The hop where the time jumps is where the problem is, or where it becomes visible.' },
  fact: {
    ar: 'traceroute بيبعت حزم بـTTL متزايد ويجمع ردود ICMP. قراءة النتيجة: (1) نجوم * * * = القفزة مش بترد (كثير من الراوترات بتحجب ICMP)، (2) زمن بيقفز فجأة وبيفضل عالي = التأخير من هنا، (3) زمن عالي في قفزة واحدة وبعدين بينزل = القفزة دي بتعمل shaping أو بتتعامل مع ICMP بأولوية منخفضة (زمن كاذب)، (4) القفزة الأخيرة مش بتوصل = الهدف بيحجب أو المسار مقطوع. القاعدة: ما تحكمش من قفزة واحدة، بص على النمط.',
    en: 'traceroute sends probes with increasing TTL and collects the ICMP replies. Reading it: stars mean that hop does not answer, which many routers do by design; a time that jumps and stays high marks where the delay lives; a spike at one hop that falls back is usually a router deprioritising ICMP rather than real delay; and a path that never reaches the target means the destination filters or the path is cut. The rule is to read the pattern, not a single hop.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> فعّل «تأخير عند قفزة» وشوف فين الزمن بيقفز، وبعدين فعّل حجب ICMP.',
    en: '<b>Try this:</b> add delay at one hop and see where the time jumps, then block ICMP.'
  },
  schematic: true,
  source: { label: 'RFC 792 (ICMP), RFC 1393 (traceroute)', url: 'https://en.wikipedia.org/wiki/Traceroute' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var slowHop = 3, blockIcmp = false;
    var HOPS = [1, 8, 12, 14, 22, 24];

    var mLast = api.metric({ label: { ar: 'آخر قفزة', en: 'Last hop' }, unit: '' });
    var mJump = api.metric({ label: { ar: 'القفزة البطيئة', en: 'Slow hop' }, unit: '' });
    var mTotal = api.metric({ label: { ar: 'الإجمالي', en: 'Total' }, unit: 'ms' });
    var mReach = api.metric({ label: { ar: 'الوصول', en: 'Reached' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y0 = 30, rowH = (h - 60) / HOPS.length;
      var times = HOPS.map(function (t, i) { return i >= slowHop ? t + 90 : t; });
      HOPS.forEach(function (t, i) {
        var y = y0 + i * rowH;
        var blocked = blockIcmp && i === 2;
        NET.text(ctx, String(i + 1), 26, y + 12, { size: 9.5, color: 'rgba(147,166,192,.9)', mono: true });
        NET.text(ctx, blocked ? '*  *  *' : '203.0.113.' + (10 + i * 7), 46, y + 12,
          { size: 10, color: blocked ? '#ef6472' : '#e8f0fa', mono: true });
        NET.text(ctx, blocked ? api.t('مفيش رد', 'no reply') : times[i] + ' ms', w - 30, y + 12,
          { size: 10, align: 'right', color: i >= slowHop ? '#ef6472' : '#37d6c2', mono: true });
        // شريط الزمن
        var bw = (w - 160) * Math.min(1, times[i] / 130);
        ctx.fillStyle = i >= slowHop ? 'rgba(239,100,114,.35)' : 'rgba(55,214,194,.30)';
        NET.rr(ctx, 150, y + 2, Math.max(3, bw), 12, 3); ctx.fill();
      });
      NET.text(ctx, api.t('الزمن بيقفز من القفزة', 'the time jumps from hop') + ' ' + (slowHop + 1),
        w / 2, h - 8, { size: 9.5, align: 'center', color: '#ef6472' });

      mLast.set('6');
      mJump.set(String(slowHop + 1));
      mTotal.set(String(times[times.length - 1]));
      mReach.set(blockIcmp ? api.t('نعم', 'yes') : api.t('نعم', 'yes'));
      fld.set(HOPS.map(function (t, i) {
        return { k: String(i + 1), v: (blockIcmp && i === 2 ? '*' : times[i] + ' ms') };
      }), api.t('المسار', 'the path'));
    }

    api.ui.slider(api.panel, {
      label: { ar: 'قفزة بطيئة', en: 'Slow hop' }, min: 0, max: 5, step: 1, value: slowHop,
      format: function (v) { return String(v + 1); }, oninput: function (v) { slowHop = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'حجب ICMP في قفزة', en: 'ICMP blocked at a hop' }, value: false,
      onLabel: { ar: 'محجوب', en: 'blocked' }, offLabel: { ar: 'واصل', en: 'allowed' },
      onchange: function (v) { blockIcmp = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> النجوم مش دليل على عطل، والزمن العالي في قفزة واحدة مش دليل على مشكلة هناك. النمط هو اللي بيقول — والقفزة اللي بعدها بتأكد.',
      '<b>Takeaway:</b> Stars do not prove a fault and a spike at one hop does not prove a problem there. The pattern speaks, and the next hop confirms it.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'diagnose', num: 86, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>',
  title: { ar: 'نفس العَرَض، تلات أعطال مختلفة', en: 'One symptom, three different faults' },
  subtitle: { ar: 'قناع غلط ولا بوابة ولا DNS', en: 'Wrong mask, wrong gateway, wrong DNS' },
  card: { ar: '«الإنترنت مش شغال» ممكن يكون قناع غلط أو بوابة غلط أو DNS. كل واحد ليه بصمة مختلفة في اختبار واحد.', en: '"The Internet is down" can be a wrong mask, a wrong gateway or a wrong DNS server, and each leaves a different fingerprint.' },
  fact: {
    ar: 'التشخيص بالترتيب: (1) هل في عنوان؟ لو 169.254 → DHCP مش شغال. (2) ping للبوابة: لو فشل → مشكلة محلية (قناع/كابل/VLAN). (3) ping لعنوان عام (8.8.8.8): لو نجح والبوابة فشلت → البوابة مش موجودة أصلًا. (4) ping لاسم (example.com): لو الاسم فشل والعنوان نجح → DNS. القناع الغلط بيدي أعراض غريبة: بعض العناوين بتشتغل وبعضها لأ، حسب إذا كانت وجهتها داخل نفس الشبكة المُعلنة.',
    en: 'Diagnose in order: is there an address at all, and if it starts with 169.254 then DHCP is not answering; can you ping the gateway, and a failure there points to something local such as the mask, the cable or the VLAN; can you ping a public address like 8.8.8.8, where success with a failing gateway means the gateway itself does not exist; and can you resolve a name, where a failing name with a working address means DNS. A wrong mask gives the strangest symptoms: some destinations work and others do not, depending on whether they fall inside the wrongly declared subnet.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر العطل وشوف أي اختبار بيفشل — البصمة هي اللي بتحدد السبب.',
    en: '<b>Try this:</b> switch the fault and watch which test fails: the fingerprint names the cause.'
  },
  schematic: true,
  source: { label: 'RFC 1122 §3.2.1 (address configuration), RFC 1918', url: 'https://en.wikipedia.org/wiki/Troubleshooting' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var fault = 'none';

    var mGw = api.metric({ label: { ar: 'البوابة', en: 'Gateway' }, unit: '' });
    var mPub = api.metric({ label: { ar: 'عنوان عام', en: 'Public IP' }, unit: '' });
    var mDns = api.metric({ label: { ar: 'اسم', en: 'DNS name' }, unit: '' });
    var mCause = api.metric({ label: { ar: 'السبب', en: 'Cause' }, unit: '' });
    var fld = api.fields();

    function results() {
      if (fault === 'mask') return { gw: false, pub: false, dns: false, cause: api.t('قناع غلط', 'wrong mask') };
      if (fault === 'gw') return { gw: false, pub: false, dns: false, cause: api.t('بوابة غلط', 'wrong gateway') };
      if (fault === 'dns') return { gw: true, pub: true, dns: false, cause: api.t('DNS غلط', 'wrong DNS') };
      if (fault === 'dhcp') return { gw: false, pub: false, dns: false, cause: api.t('مفيش DHCP', 'no DHCP') };
      return { gw: true, pub: true, dns: true, cause: api.t('سليم', 'healthy') };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var r = results();
      var rows = [
        { n: api.t('العنوان', 'address'), v: fault === 'dhcp' ? '169.254.7.3' : '192.168.1.10', ok: fault !== 'dhcp' },
        { n: api.t('ping البوابة', 'ping gateway'), v: r.gw ? api.t('رد', 'reply') : api.t('فشل', 'fail'), ok: r.gw },
        { n: 'ping 8.8.8.8', v: r.pub ? api.t('رد', 'reply') : api.t('فشل', 'fail'), ok: r.pub },
        { n: 'ping example.com', v: r.dns ? api.t('رد', 'reply') : api.t('فشل', 'fail'), ok: r.dns }
      ];
      rows.forEach(function (row, i) {
        var y = 26 + i * 30;
        ctx.fillStyle = row.ok ? 'rgba(91,217,122,.12)' : 'rgba(239,100,114,.14)';
        ctx.strokeStyle = row.ok ? 'rgba(91,217,122,.6)' : 'rgba(239,100,114,.6)'; ctx.lineWidth = 1;
        NET.rr(ctx, 22, y, w - 44, 26, 4); ctx.fill(); ctx.stroke();
        NET.text(ctx, row.n, 32, y + 17, { size: 10, color: '#e8f0fa' });
        NET.text(ctx, row.v, w - 32, y + 17, { size: 10, align: 'right', color: row.ok ? '#5bd97a' : '#ef6472', mono: true });
      });
      NET.text(ctx, api.t('السبب', 'cause') + ': ' + r.cause, w / 2, h - 10, { size: 11, align: 'center', color: '#f7b23f' });

      mGw.set(r.gw ? api.t('رد', 'reply') : api.t('فشل', 'fail'));
      mPub.set(r.pub ? api.t('رد', 'reply') : api.t('فشل', 'fail'));
      mDns.set(r.dns ? api.t('رد', 'reply') : api.t('فشل', 'fail'));
      mCause.set(r.cause);
      fld.set([
        { k: api.t('القناع', 'mask'), v: fault === 'mask' ? '255.255.0.0' : '255.255.255.0' },
        { k: api.t('البوابة', 'gateway'), v: fault === 'gw' ? '192.168.2.1' : '192.168.1.1' },
        { k: 'DNS', v: fault === 'dns' ? '10.0.0.99' : '192.168.1.1' },
        { k: 'DHCP', v: fault === 'dhcp' ? api.t('مش شغال', 'not answering') : api.t('شغال', 'working') }
      ], api.t('الإعداد', 'configuration'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'العطل', en: 'Fault' },
      options: [
        { value: 'none', label: api.t('سليم', 'none') },
        { value: 'mask', label: api.t('قناع', 'mask') },
        { value: 'gw', label: api.t('بوابة', 'gateway') },
        { value: 'dns', label: api.t('DNS', 'DNS') },
        { value: 'dhcp', label: api.t('DHCP', 'DHCP') }
      ],
      value: 'none', onchange: function (v) { fault = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاختبارات بالترتيب بتضيّق الاحتمال: عنوان ← بوابة ← عنوان عام ← اسم. كل خطوة بتشيل نص الاحتمالات، والقناع الغلط هو اللي بيدي أعراض كاذبة.',
      '<b>Takeaway:</b> Testing in order narrows the cause: address, then gateway, then a public address, then a name. Each step halves the possibilities, and a wrong mask is what produces false symptoms.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'packet-capture', num: 87, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 10h16M4 14h16M4 18h10" opacity=".5"/><circle cx="18" cy="18" r="2.4"/></svg>',
  title: { ar: 'اقرأ الالتقاط قبل ما تخمّن', en: 'Read the capture before you guess' },
  subtitle: { ar: 'تشخيص من حزم ملتقطة', en: 'Diagnosing from captured packets' },
  card: { ar: 'الالتقاط بيقول الحقيقة: مين بعت، مين رد، وإيه اللي ما جاش. التخمين بيقول حكاية، الالتقاط بيقول القصة.', en: 'A capture tells the truth: who sent, who answered, and what never arrived. Guessing tells a story; a capture tells the story that happened.' },
  fact: {
    ar: 'قراءة الالتقاط: (1) SYN من غير SYN-ACK = السيرفر مش بيرد أو الجدار بيمنع، (2) SYN ثم RST = السيرفر رفض (منفذ مقفول)، (3) إعادة إرسال متكررة = فقد في الطريق، (4) نافذة صفر (ZeroWindow) = المستقبل مش قادر يستقبل، (5) طلبات DNS بدون رد = مشكلة DNS. الأدوات: tcpdump على لينكس، Wireshark للتحليل. الفلتر هو المهارة الحقيقية: tcp port 443 and host 10.0.0.5.',
    en: 'Reading a capture: a SYN with no SYN-ACK means the server is silent or a firewall is dropping it; a SYN answered by RST means the server refused, the port is closed; repeated retransmissions mean loss along the path; a zero window means the receiver cannot keep up; DNS queries with no answers mean a resolver problem. The tools are tcpdump on Linux and Wireshark for analysis, and the real skill is the filter: tcp port 443 and host 10.0.0.5.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل السيناريو وشوف الحزم بتقول إيه — كل سيناريو ليه بصمة مختلفة.',
    en: '<b>Try this:</b> switch scenarios and read the packets: each fault has its own fingerprint.'
  },
  schematic: true,
  source: { label: 'RFC 9293 (state machine), tcpdump/Wireshark documentation', url: 'https://en.wikipedia.org/wiki/Packet_analyzer' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var scenario = 'ok';

    var mPackets = api.metric({ label: { ar: 'حزم', en: 'Packets' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var mCause = api.metric({ label: { ar: 'التشخيص', en: 'Diagnosis' }, unit: '' });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Elapsed' }, unit: 's' });
    var fld = api.fields();

    var SCEN = {
      ok: [{ d: 1, t: 'SYN' }, { d: -1, t: 'SYN, ACK' }, { d: 1, t: 'ACK' }, { d: 1, t: 'GET /' }, { d: -1, t: '200 OK' }],
      silent: [{ d: 1, t: 'SYN' }, { d: 1, t: 'SYN retrans' }, { d: 1, t: 'SYN retrans' }],
      refused: [{ d: 1, t: 'SYN' }, { d: -1, t: 'RST, ACK' }],
      zero: [{ d: 1, t: 'GET /' }, { d: -1, t: 'ACK win=0' }, { d: 1, t: 'window probe' }, { d: -1, t: 'ACK win=0' }],
      dns: [{ d: 1, t: 'A? example.com' }, { d: 1, t: 'A? retrans' }, { d: 1, t: 'A? retrans' }]
    };
    var CAUSE = {
      ok: { ar: 'اتصال سليم', en: 'healthy connection' },
      silent: { ar: 'السيرفر مش بيرد أو الجدار بيمنع', en: 'server silent or firewall dropping' },
      refused: { ar: 'المنفذ مقفول — السيرفر رد بـRST', en: 'port closed — server answered RST' },
      zero: { ar: 'نافذة صفر: المستقبل مش قادر يستقبل', en: 'zero window: receiver cannot accept' },
      dns: { ar: 'DNS مش بيرد', en: 'DNS is not answering' }
    };

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var pkts = SCEN[scenario];
      var y0 = 30, rowH = Math.min(26, (h - 60) / pkts.length);
      pkts.forEach(function (p, i) {
        var y = y0 + i * rowH;
        var col = p.t.indexOf('RST') >= 0 || p.t.indexOf('retrans') >= 0 || p.t.indexOf('win=0') >= 0 ? '#ef6472'
          : p.d > 0 ? '#37d6c2' : '#f7b23f';
        NET.text(ctx, String(i + 1), 24, y + 12, { size: 9, color: 'rgba(147,166,192,.8)', mono: true });
        NET.text(ctx, (p.d > 0 ? api.t('→', '→') : api.t('←', '←')) + ' ' + p.t, 44, y + 12,
          { size: 10, color: col, mono: true });
      });
      NET.text(ctx, api.pick(CAUSE[scenario]), w / 2, h - 10, { size: 10.5, align: 'center', color: '#f7b23f' });

      mPackets.set(String(pkts.length));
      mState.set(scenario === 'ok' ? api.t('تم', 'established') : api.t('فشل', 'failed'));
      mCause.set(api.pick(CAUSE[scenario]));
      mTime.set(scenario === 'silent' ? '21' : scenario === 'ok' ? '0.4' : '3');
      fld.set([
        { k: api.t('الفلتر', 'filter'), v: 'tcp port 443' },
        { k: api.t('الحزم', 'packets'), v: String(pkts.length) },
        { k: api.t('الحالة', 'state'), v: scenario },
        { k: api.t('السبب', 'cause'), v: api.pick(CAUSE[scenario]) }
      ], api.t('الالتقاط', 'capture'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'السيناريو', en: 'Scenario' },
      options: [
        { value: 'ok', label: api.t('سليم', 'ok') },
        { value: 'silent', label: api.t('صامت', 'silent') },
        { value: 'refused', label: api.t('مرفوض', 'refused') },
        { value: 'zero', label: api.t('نافذة صفر', 'zero window') },
        { value: 'dns', label: api.t('DNS', 'DNS') }
      ],
      value: 'ok', onchange: function (v) { scenario = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل عطل ليه بصمة حزم. اللي بيميّز المهندس مش إنه عارف الأدوات، إنه بيقرأ البصمة قبل ما يغيّر حاجة.',
      '<b>Takeaway:</b> Every fault has a packet fingerprint. What separates an engineer is not knowing the tools but reading the fingerprint before changing anything.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'duplex-mismatch', num: 88, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 9h8M4 9l2-2M4 9l2 2"/><path d="M20 15h-8M20 15l-2-2M20 15l-2 2"/></svg>',
  title: { ar: 'سرعة كويسة وتصادمات غريبة؟ الاتجاه المزدوج', en: 'Good speed and odd collisions? Check duplex' },
  subtitle: { ar: 'عدم تطابق الاتجاه المزدوج', en: 'Duplex mismatch' },
  card: { ar: 'لو طرف شغّال full والطرف التاني half، الأول بيبعت في أي وقت والتاني بيعتبر ده تصادم. النتيجة: بطء شديد مع سرعة تقول إن كل حاجة تمام.', en: 'If one end is full duplex and the other half, the first sends whenever it likes and the second reads that as a collision: terrible performance while the link speed claims everything is fine.' },
  fact: {
    ar: 'في الاتجاه المزدوج الكامل، الطرفين بيبعتوا في نفس الوقت على زوجين منفصلين من الأسلاك. لو طرف full والتاني half: الـhalf بيبعت بس لما الخط فاضي، والـfull بيبعت في أي وقت — فالـhalf بيشوف تصادمات «متأخرة» (late collisions) وبيعيد الإرسال، والـfull مش بيعرف إن فيه مشكلة. الأعراض: بطء شديد (أحيانًا 10% من السرعة)، تصادمات متأخرة في العدّادات، وأخطاء CRC. الحل: ثبّت الاتجاه على الطرفين، أو auto على الطرفين — مش واحد ثابت وواحد auto.',
    en: 'In full duplex both ends transmit at once on separate wire pairs. With one end full and the other half, the half-duplex side only sends when the line is free while the full side sends whenever it wants, so the half side records late collisions and retransmits while the full side never notices. The symptoms are brutal slowness, sometimes a tenth of the link rate, late collisions in the counters and CRC errors. The fix is to pin duplex on both ends or leave auto on both; one pinned and one auto is the failure.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلّي طرف full والتاني half وشوف الإنتاجية والتصادمات المتأخرة.',
    en: '<b>Try this:</b> set one end full and the other half and watch throughput and late collisions.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3 §28-32 (autonegotiation), §3.2 (full duplex)', url: 'https://en.wikipedia.org/wiki/Duplex_mismatch' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var a = 'auto', b = 'auto';

    var mSpeed = api.metric({ label: { ar: 'الإنتاجية', en: 'Throughput' }, unit: 'Mbps' });
    var mLate = api.metric({ label: { ar: 'تصادمات متأخرة', en: 'Late collisions' } });
    var mCrc = api.metric({ label: { ar: 'أخطاء CRC', en: 'CRC errors' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function mode(x) { return x === 'auto' ? 'full' : x; }
    function calc() {
      var m1 = mode(a), m2 = mode(b);
      var mismatch = m1 !== m2;
      return { mismatch: mismatch, speed: mismatch ? 8 : 940, late: mismatch ? 1240 : 0, crc: mismatch ? 86 : 0 };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var y = h * 0.40;
      NET.dev(ctx, 70, y, 'switch', { r: 15, color: '#37d6c2', label: 'SW' });
      NET.dev(ctx, w - 70, y, 'server', { r: 14, color: '#f7b23f', label: api.t('سيرفر', 'server') });
      NET.link(ctx, 88, y, w - 88, y, { color: c.mismatch ? 'rgba(239,100,114,.8)' : 'rgba(55,214,194,.7)', width: 2 });

      NET.text(ctx, 'full duplex', 88, y - 18, { size: 9.5, color: '#37d6c2' });
      NET.text(ctx, mode(b) === 'full' ? 'full duplex' : 'half duplex', w - 88, y - 18, { size: 9.5, align: 'right', color: mode(b) === 'full' ? '#37d6c2' : '#ef6472' });
      if (c.mismatch) {
        for (var i = 0; i < 3; i++) NET.pkt(ctx, w * 0.4 + i * 60, y + 26, api.t('تصادم', 'collision'), { color: '#ef6472', w: 58, h: 14, glow: false });
      }
      NET.text(ctx, c.mismatch ? api.t('عدم تطابق: half بيعتبر الإرسال تصادم', 'mismatch: half reads the traffic as collisions')
        : api.t('متوافق', 'matched'), w / 2, h - 10, { size: 10.5, align: 'center', color: c.mismatch ? '#ef6472' : '#5bd97a' });

      mSpeed.set(String(c.speed));
      mLate.set(String(c.late));
      mCrc.set(String(c.crc));
      mState.set(c.mismatch ? api.t('متدهور', 'degraded') : api.t('سليم', 'healthy'));
      fld.set([
        { k: 'SW', v: a },
        { k: api.t('السيرفر', 'server'), v: b },
        { k: api.t('الإنتاجية', 'throughput'), v: c.speed + ' Mbps' },
        { k: 'late collisions', v: String(c.late) }
      ], api.t('الوصلة', 'the link'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'السويتش', en: 'Switch' },
      options: [{ value: 'auto', label: 'auto' }, { value: 'full', label: 'full' }, { value: 'half', label: 'half' }],
      value: 'auto', onchange: function (v) { a = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'السيرفر', en: 'Server' },
      options: [{ value: 'auto', label: 'auto' }, { value: 'full', label: 'full' }, { value: 'half', label: 'half' }],
      value: 'auto', onchange: function (v) { b = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السرعة في العدّاد مش دليل على الصحة. عدم تطابق الاتجاه بيدي وصلة «شغالة» بإنتاجية عُشر الحقيقة — وبانخفاض مش واضح في أي مؤشر غير التصادمات المتأخرة.',
      '<b>Takeaway:</b> The speed in the counter is no proof of health. A duplex mismatch gives a working link at a tenth of its rate, with no signal except late collisions.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'port-security', num: 89, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="8" width="6" height="8" rx="1"/><path d="M12 12h8M16 9v6" opacity=".6"/></svg>',
  title: { ar: 'جهاز غريب على منفذك', en: 'A stranger on your port' },
  subtitle: { ar: 'أمن المنافذ وغرق جدول MAC', en: 'Port security and MAC flooding' },
  card: { ar: 'كل منفذ متوقع عليه عنوان MAC معروف. أي عنوان جديد بيتمنع — وده بيوقف هجوم بيغرق جدول السويتش عشان يحوّله لهَب.', en: 'Each port expects a known MAC. A new address is blocked, which stops the attack that floods the switch table to turn it into a hub.' },
  fact: {
    ar: 'هجوم غرق جدول MAC: المهاجم بيبعت إطارات بعناوين مصدر عشوائية كتير، فجدول CAM بيتملى وينمسح، والسويتش يبدأ يبث كل حاجة على كل المنافذ — يعني يتحوّل لهَب ويسمح بالتنصّت. port security بيحدد عدد عناوين MAC لكل منفذ وبيتصرف (block / shutdown / restrict). الإعدادات: maximum 1، violation shutdown، sticky MAC. كمان DHCP snooping وDAI بيمنعوا تسميم ARP وDHCP.',
    en: 'A MAC flooding attack sends frames with many random source addresses until the CAM table overflows and entries age out, at which point the switch floods everything to every port and behaves like a hub, which enables sniffing. Port security caps the number of MAC addresses per port and acts on a violation by blocking, restricting or shutting the port down. Typical settings are a maximum of one, shutdown on violation, and sticky learning. DHCP snooping and dynamic ARP inspection close the matching holes in DHCP and ARP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل الهجوم بدون حماية وشوف الجدول بيتملى، وبعدين فعّل port security.',
    en: '<b>Try this:</b> run the attack without protection and watch the table fill, then enable port security.'
  },
  schematic: true,
  source: { label: 'IEEE 802.1D §7.9 (port security), Cisco port-security docs', url: 'https://en.wikipedia.org/wiki/MAC_flooding' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var attack = true, security = false;

    var mEntries = api.metric({ label: { ar: 'مدخلات CAM', en: 'CAM entries' } });
    var mMode = api.metric({ label: { ar: 'وضع السويتش', en: 'Switch mode' }, unit: '' });
    var mBlocked = api.metric({ label: { ar: 'منافذ مقفولة', en: 'Blocked ports' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();
    var LIMIT = 8192;

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var entries = attack ? (security ? 400 : LIMIT) : 120;
      var full = entries >= LIMIT;
      var y = h * 0.40;
      NET.dev(ctx, 70, y, 'switch', { r: 16, color: security ? '#37d6c2' : '#f7b23f', label: 'SW' });
      NET.dev(ctx, w - 70, y, 'laptop', { r: 13, color: attack ? '#ef6472' : '#93a6c0', label: api.t('مهاجم', 'attacker') });
      NET.link(ctx, 88, y, w - 88, y, { color: attack ? 'rgba(239,100,114,.8)' : 'rgba(120,160,200,.35)', width: attack ? 2 : 1.3 });
      if (attack) {
        for (var i = 0; i < 6; i++) NET.pkt(ctx, w * 0.35 + i * 46, y - 24, '▪', { color: security ? '#f7b23f' : '#ef6472', w: 10, h: 10, glow: false });
      }

      // شريط امتلاء الجدول
      var bx = 40, bw = w - 80, by = h * 0.66;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, bx, by, bw, 20, 4); ctx.fill();
      ctx.fillStyle = full ? 'rgba(239,100,114,.6)' : 'rgba(55,214,194,.45)';
      ctx.strokeStyle = full ? '#ef6472' : '#37d6c2'; ctx.lineWidth = 1.2;
      NET.rr(ctx, bx, by, Math.max(4, bw * Math.min(1, entries / LIMIT)), 20, 4); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('جدول CAM', 'CAM table') + ' ' + entries + ' / ' + LIMIT, bx + 6, by + 14,
        { size: 9.5, color: '#e8f0fa' });

      NET.text(ctx, security ? api.t('port security: العناوين الزايدة ممنوعة', 'port security: extra addresses refused')
        : full ? api.t('الجدول امتلى → السويتش بقى هَب', 'table full → the switch is a hub') : api.t('الجدول سليم', 'table healthy'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: security ? '#5bd97a' : full ? '#ef6472' : '#37d6c2' });

      mEntries.set(String(entries));
      mMode.set(full ? api.t('هَب', 'hub') : api.t('سويتش', 'switch'));
      mBlocked.set(security ? '1' : '0');
      mState.set(security ? api.t('محمي', 'protected') : full ? api.t('مخترق', 'flooded') : api.t('سليم', 'healthy'));
      fld.set([
        { k: api.t('الحد لكل منفذ', 'max per port'), v: '1' },
        { k: api.t('عند المخالفة', 'violation'), v: 'shutdown' },
        { k: 'sticky', v: api.t('مفعّل', 'on') },
        { k: 'DAI', v: api.t('مفعّل', 'on') }
      ], api.t('الإعداد', 'configuration'));
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'هجوم غرق MAC', en: 'MAC flooding' }, value: true,
      onLabel: { ar: 'شغّال', en: 'running' }, offLabel: { ar: 'متوقف', en: 'stopped' },
      onchange: function (v) { attack = v; draw(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'Port security', en: 'Port security' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { security = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> السويتش بيثق في عناوين المصدر. الحماية مش في السويتش نفسه، في الإعداد اللي بيحدد كل منفذ بيشوف كام عنوان.',
      '<b>Takeaway:</b> A switch trusts source addresses. The defence is not in the switch but in the configuration that says how many addresses a port may see.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'cable-physics', num: 90, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12c3 0 3-4 6-4s3 8 6 8 3-4 6-4" opacity=".8"/></svg>',
  title: { ar: 'الكابل مش سلك سحري', en: 'A cable is not a magic wire' },
  subtitle: { ar: 'التوهين والمدى', en: 'Attenuation and distance' },
  card: { ar: 'الإشارة بتضعف مع الطول. النحاس بيمشي 100 متر، والألياف كيلومترات — والفرق مش في السرعة بس، في المدى.', en: 'Signal weakens with distance. Copper runs 100 metres and fibre runs kilometres, and the difference is not only speed but reach.' },
  fact: {
    ar: 'التوهين: النحاس (Cat5e/6) بيفقد الإشارة تدريجيًا، والمعيار بيحدد 100 متر كحد أقصى للـ1000BASE-T — مش لأن الإشارة بتختفي فجأة، لكن لأن هامش الضوضاء بيخلص. الألياف multimode بتمشي 300-550 متر على 10 جيجا، والألياف single-mode عشرات الكيلومترات. كمان: النحاس بيتأثر بالكهرباء والمغناطيسية (EMI)، والألياف لأ. والـPoE بيقلل المدى لو السحب عالي: 100 واط على كابل رفيع = حرارة وفقد أكبر.',
    en: 'Attenuation means copper loses signal gradually, and the standard caps 1000BASE-T at 100 metres, not because the signal vanishes but because the noise margin runs out. Multimode fibre carries 10 Gigabit for 300 to 550 metres and single-mode for tens of kilometres. Copper also picks up electrical and magnetic interference while fibre does not. Power over Ethernet shortens the practical distance when the draw is high, since 100 watts through a thin cable means heat and more loss.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> طوّل الكابل لـ200 متر وشوف الإشارة بتنزل تحت الحد والوصلة بتفشل.',
    en: '<b>Try this:</b> stretch the cable to 200 metres and the signal falls under the limit and the link fails.'
  },
  schematic: true,
  source: { label: 'IEEE 802.3 §40 (1000BASE-T limits), TIA-568 cabling standard', url: 'https://en.wikipedia.org/wiki/Category_6_cable' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var medium = 'copper', dist = 100, rate = 1000;

    var mBudget = api.metric({ label: { ar: 'الميزانية', en: 'Budget' }, unit: 'm' });
    var mSignal = api.metric({ label: { ar: 'الإشارة', en: 'Signal' }, unit: '%' });
    var mState = api.metric({ label: { ar: 'الوصلة', en: 'Link' }, unit: '' });
    var mRate = api.metric({ label: { ar: 'السرعة', en: 'Rate' }, unit: 'Mbps' });
    var fld = api.fields();

    function calc() {
      var maxD = medium === 'copper' ? (rate >= 10000 ? 55 : 100) : (rate >= 10000 ? 400 : 10000);
      // توهين أُسّي: كل 100 متر بيفقد 20 دسيبل تقريبًا في النحاس
      var loss = medium === 'copper' ? Math.pow(10, -dist / 100 * 1.0) : Math.pow(10, -dist / 10000 * 1.0);
      return { max: maxD, signal: Math.max(0, loss * 100), ok: dist <= maxD };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = calc();
      var y = h * 0.36, x0 = 50, x1 = w - 50;
      NET.dev(ctx, x0, y, 'switch', { r: 14, color: '#37d6c2', label: 'SW' });
      NET.dev(ctx, x1, y, 'host', { r: 13, color: c.ok ? '#f7b23f' : '#6b809b', label: api.t('جهاز', 'host') });

      // خط بمقاطع، التوهين بيقلل السُمك
      var segs = 24;
      for (var i = 0; i < segs; i++) {
        var sx = x0 + 20 + (x1 - x0 - 40) * (i / segs);
        var sw2 = (x1 - x0 - 40) / segs;
        var amp = 1 - i / segs;
        ctx.strokeStyle = medium === 'copper'
          ? 'rgba(247,178,63,' + (0.25 + 0.6 * amp) + ')'
          : 'rgba(126,208,255,' + (0.25 + 0.6 * amp) + ')';
        ctx.lineWidth = 1 + 2 * amp;
        ctx.beginPath();
        ctx.moveTo(sx, y);
        ctx.lineTo(sx + sw2, y);
        ctx.stroke();
      }
      NET.text(ctx, medium === 'copper' ? api.t('نحاس', 'copper') : api.t('ألياف', 'fibre'), w / 2, y - 20,
        { size: 10, align: 'center', color: 'rgba(147,166,192,.9)' });
      NET.text(ctx, dist + ' m', w / 2, y + 22, { size: 10.5, align: 'center', color: c.ok ? '#5bd97a' : '#ef6472', mono: true });
      NET.text(ctx, c.ok ? api.t('الوصلة شغّالة', 'link is up') : api.t('أطول من الحد — الوصلة بتفشل', 'beyond the limit — link fails'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: c.ok ? '#5bd97a' : '#ef6472' });

      mBudget.set(String(c.max));
      mSignal.set(c.signal.toFixed(0));
      mState.set(c.ok ? api.t('شغّالة', 'up') : api.t('فاشلة', 'down'));
      mRate.set(c.ok ? String(rate) : '0');
      fld.set([
        { k: api.t('الوسيط', 'medium'), v: medium },
        { k: api.t('المسافة', 'distance'), v: dist + ' m' },
        { k: api.t('الحد', 'limit'), v: c.max + ' m' },
        { k: api.t('الإشارة', 'signal'), v: c.signal.toFixed(0) + '%' }
      ], api.t('الوصلة', 'the link'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الوسيط', en: 'Medium' },
      options: [{ value: 'copper', label: api.t('نحاس', 'Copper') }, { value: 'fibre', label: api.t('ألياف', 'Fibre') }],
      value: 'copper', onchange: function (v) { medium = v; draw(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'المسافة', en: 'Distance' }, min: 5, max: 5000, step: 5, value: dist,
      format: function (v) { return v + ' m'; }, oninput: function (v) { dist = v; draw(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'السرعة', en: 'Rate' },
      options: [{ value: 1000, label: '1G' }, { value: 10000, label: '10G' }],
      value: 1000, onchange: function (v) { rate = Number(v); draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المدى مش تفصيلة، هو قيد فيزيائي. عشان كده التصميم بيقيس المسافات قبل ما يختار الوسيط، مش بعد ما الوصلة تفشل.',
      '<b>Takeaway:</b> Reach is not a detail, it is a physical constraint, which is why design measures distance before choosing the medium rather than after the link fails.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ipv6-format', num: 91, category: 'ipv6',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h10M4 17h16"/><circle cx="18" cy="12" r="2"/></svg>',
  title: { ar: 'عنوان بـ128 بت', en: 'A 128-bit address' },
  subtitle: { ar: 'تنسيق IPv6 وضغطه', en: 'IPv6 format and compression' },
  card: { ar: 'IPv6 مش IPv4 طويل. 8 مجموعات، وقواعد ضغط صارمة: الأصفار البادئة بتتشال مرة واحدة، والصفر المتكرر بيتكتب مرة واحدة بـ::', en: 'IPv6 is not a longer IPv4. Eight groups, with strict compression rules: leading zeros drop, and one run of zeros becomes ::.' },
  fact: {
    ar: 'العنوان 128 بت = 8 مجموعات من 16 بت، كل مجموعة 4 أرقام hex. قواعد الضغط (RFC 5952): (1) الأصفار البادئة في كل مجموعة بتتشال: 2001:0db8 → 2001:db8. (2) مجموعة أصفار كاملة بتتكتب 0. (3) أطول سلسلة أصفار متتالية بتتحول لـ:: مرة واحدة بس — لو فيه سلسلتين، الضغط للأطول. (4) :: ممنوع في عنوان فيه جزء IPv4 مدمج. (5) الحروف صغيرة. مثال: 2001:0db8:0000:0000:0000:ff00:0042:8329 → 2001:db8::ff00:42:8329. البادئة للشبكة /64 عادة، وده بيترك 64 بت للجهاز.',
    en: 'An address is 128 bits: eight 16-bit groups of four hex digits. The compression rules in RFC 5952 are: leading zeros inside a group drop, so 2001:0db8 becomes 2001:db8; a group of all zeros is written 0; the longest run of zero groups becomes :: exactly once, and if two runs tie the leftmost wins; :: is not allowed when an embedded IPv4 part follows; and letters are lowercase. So 2001:0db8:0000:0000:0000:ff00:0042:8329 becomes 2001:db8::ff00:42:8329. A /64 prefix is the normal network size, leaving 64 bits for the host.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب عنوان طويل وشوف الضغط بيحصل خطوة بخطوة.',
    en: '<b>Try this:</b> type a long address and watch compression happen step by step.'
  },
  schematic: true,
  source: { label: 'RFC 8200 (IPv6), RFC 5952 (text representation), RFC 4291', url: 'https://www.rfc-editor.org/rfc/rfc5952' },

  init: function (api) {
    var st = api.stage({ ratio: 0.40 });
    var groups = ['2001', '0db8', '0000', '0000', '0000', 'ff00', '0042', '8329'];

    var mFull = api.metric({ label: { ar: 'الطول الكامل', en: 'Full length' }, unit: 'ch' });
    var mShort = api.metric({ label: { ar: 'بعد الضغط', en: 'Compressed' }, unit: 'ch' });
    var mBits = api.metric({ label: { ar: 'عدد البتات', en: 'Bits' }, unit: 'bit' });
    var mPrefix = api.metric({ label: { ar: 'الشبكة', en: 'Prefix' }, unit: '' });
    var fld = api.fields();

    function compress(g) {
      var arr = g.map(function (x) { return x.replace(/^0+(?=.)/, '').toLowerCase(); });
      var best = -1, bestLen = 0, i = 0;
      while (i < arr.length) {
        if (arr[i] === '0') {
          var j = i; while (j < arr.length && arr[j] === '0') j++;
          if (j - i > bestLen) { bestLen = j - i; best = i; }
          i = j;
        } else i++;
      }
      var out;
      if (bestLen >= 2) {
        var left = arr.slice(0, best).join(':');
        var right = arr.slice(best + bestLen).join(':');
        out = left + '::' + right;
        if (!left) out = '::' + right;
        if (!right) out = left + '::';
      } else out = arr.join(':');
      return { arr: arr, out: out, best: best, bestLen: bestLen };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var c = compress(groups);
      var full = groups.join(':');
      // مجموعات
      var bw = (w - 60) / 8;
      for (var i = 0; i < 8; i++) {
        var x = 30 + i * bw;
        var inRun = c.bestLen >= 2 && i >= c.best && i < c.best + c.bestLen;
        ctx.fillStyle = inRun ? 'rgba(55,214,194,.18)' : 'rgba(20,34,52,.9)';
        ctx.strokeStyle = inRun ? 'rgba(55,214,194,.8)' : 'rgba(120,160,200,.3)';
        ctx.lineWidth = 1.2;
        NET.rr(ctx, x + 3, h * 0.24, bw - 6, 34, 4); ctx.fill(); ctx.stroke();
        ctx.direction = 'ltr';
        NET.text(ctx, c.arr[i], x + bw / 2, h * 0.24 + 22, { size: 11, align: 'center', color: inRun ? '#37d6c2' : '#e8f0fa', mono: true });
        NET.text(ctx, '[' + (i + 1) + ']', x + bw / 2, h * 0.24 - 6, { size: 8, align: 'center', color: 'rgba(147,166,192,.7)' });
      }
      ctx.direction = 'ltr';
      NET.text(ctx, full, w / 2, h * 0.58, { size: 11, align: 'center', color: 'rgba(147,166,192,.9)', mono: true });
      NET.text(ctx, c.out, w / 2, h * 0.76, { size: 15, align: 'center', color: '#f7b23f', mono: true });
      NET.text(ctx, api.t('قاعدة RFC 5952: :: مرة واحدة فقط', 'RFC 5952: :: only once'), w / 2, h - 10,
        { size: 9.5, align: 'center', color: 'rgba(147,166,192,.75)' });

      mFull.set(String(full.length));
      mShort.set(String(c.out.length));
      mBits.set('128');
      mPrefix.set('/64');
      fld.set([
        { k: api.t('عدد المجموعات', 'groups'), v: '8 × 16' },
        { k: api.t('أطول سلسلة أصفار', 'zero run'), v: c.bestLen ? c.bestLen + ' ' + api.t('مجموعة', 'groups') : '—' },
        { k: api.t('قاعدة', 'rule'), v: 'RFC 5952' },
        { k: api.t('عنوان الشبكة', 'network'), v: '2001:db8::/64' }
      ], api.t('التفكيك', 'breakdown'));
    }

    api.ui.button(api.panel, { label: { ar: 'اضغط عنوان فيه أصفار أقل', en: 'Try an address with fewer zeros' }, onclick: function () {
      groups = groups[2] === '0000'
        ? ['fe80', '0000', '0000', '0000', '0201', '0000', '0000', '0001']
        : ['2001', '0db8', '0000', '0000', '0000', 'ff00', '0042', '8329'];
      draw();
    }});

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الضغط مش تجميل. :: بيمثل عدد متغير من الأصفار، فلو كتبته مرتين العنوان بيبقى غامض — عشان كده القاعدة صارمة.',
      '<b>Takeaway:</b> Compression is not cosmetic. :: stands for a variable number of zero groups, so writing it twice makes the address ambiguous, which is why the rule is strict.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'ipv6-nd', num: 92, category: 'ipv6',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><path d="M12 5V2M12 22v-3M5 12H2M22 12h-3"/></svg>',
  title: { ar: 'مفيش بث في IPv6', en: 'No broadcast in IPv6' },
  subtitle: { ar: 'ICMPv6 و Neighbor Discovery', en: 'ICMPv6 and Neighbor Discovery' },
  card: { ar: 'ARP اختفى. IPv6 بيسأل بـICMPv6 Neighbor Solicitation، والجهاز بيرد بـNeighbor Advertisement — والبث العام اتشال خالص.', en: 'ARP is gone. IPv6 asks with an ICMPv6 Neighbor Solicitation and the host answers with a Neighbor Advertisement, and broadcast itself was removed.' },
  fact: {
    ar: 'IPv6 مفيش فيه broadcast ولا ARP. اللي بيعمل الشغل ده ICMPv6 Neighbor Discovery (RFC 4861) وخمس رسائل: Router Solicitation وRouter Advertisement (بيعلنوا البادئة والبوابة)، وNeighbor Solicitation وNeighbor Advertisement (بديل ARP)، وRedirect. الـNeighbor Solicitation بيتبعت لعنوان multicast مخصص (solicited-node multicast) بدل بث عام، فالجهاز اللي مش معني بالرسالة مش بيصحى. كمان الـND بيقوم بكشف العناوين المكررة (DAD) قبل استخدام العنوان، والـRouter Advertisement هو اللي بيدي البادئة للـSLAAC.',
    en: 'IPv6 has no broadcast and no ARP. The work is done by ICMPv6 Neighbor Discovery (RFC 4861) with five messages: Router Solicitation and Router Advertisement, which announce the prefix and gateway; Neighbor Solicitation and Neighbor Advertisement, which replace ARP; and Redirect. A Neighbor Solicitation goes to a solicited-node multicast address instead of a global broadcast, so hosts with no interest stay asleep. Discovery also performs duplicate address detection before an address is used, and Router Advertisement is what hands out the prefix for stateless autoconfiguration.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلي جهازين يعملوا DAD في نفس الوقت وشوف التعارض.',
    en: '<b>Try this:</b> let two hosts run duplicate address detection at the same time and watch the clash.'
  },
  schematic: true,
  source: { label: 'RFC 4861 (Neighbor Discovery), RFC 4443 (ICMPv6), RFC 4291 §2.7', url: 'https://www.rfc-editor.org/rfc/rfc4861' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var step = 0; // 0 RS/RA, 1 NS, 2 NA, 3 done
    var dup = false;

    var mMsg = api.metric({ label: { ar: 'الرسالة', en: 'Message' }, unit: '' });
    var mDest = api.metric({ label: { ar: 'الوجهة', en: 'Destination' }, unit: '' });
    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' }, unit: '' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    var steps = [
      { msg: 'Router Solicitation', type: '133', dest: 'ff02::2', ar: 'الجهاز بيسأل: مين الراوتر؟', en: 'Host asks: who is the router?' },
      { msg: 'Router Advertisement', type: '134', dest: 'ff02::1', ar: 'الراوتر بيعلن البادئة والبوابة', en: 'Router announces prefix and gateway' },
      { msg: 'Neighbor Solicitation', type: '135', dest: 'ff02::1:ff..', ar: 'مين صاحب العنوان ده؟', en: 'Who holds this address?' },
      { msg: 'Neighbor Advertisement', type: '136', dest: 'unicast', ar: 'أنا، وده الـMAC بتاعي', en: 'Me, and here is my MAC' }
    ];

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var y = h * 0.38;
      NET.dev(ctx, 60, y, 'router', { r: 15, color: '#7ed0ff', label: 'R' });
      NET.dev(ctx, w - 60, y, 'host', { r: 14, color: '#37d6c2', label: 'A' });
      if (dup) NET.dev(ctx, w - 60, y + 70, 'host', { r: 12, color: '#ef6472', label: 'B' });
      NET.link(ctx, 78, y, w - 78, y, { color: 'rgba(120,160,200,.3)', width: 1.3 });
      if (dup) NET.link(ctx, w - 60, y + 18, w - 60, y + 56, { color: 'rgba(239,100,114,.6)', width: 1.2 });

      var s = steps[Math.min(step, 3)];
      var dir = step <= 1 ? 1 : -1;
      NET.pkt(ctx, dir > 0 ? w * 0.42 : w * 0.56, y - 26, '▸', { color: dir > 0 ? '#f7b23f' : '#5bd97a', w: 12, h: 12 });
      ctx.direction = 'ltr';
      NET.text(ctx, s.msg, w / 2, h * 0.13, { size: 11.5, align: 'center', color: '#f7b23f', mono: true });
      NET.text(ctx, 'type ' + s.type + ' → ' + s.dest, w / 2, h * 0.22, { size: 9.5, align: 'center', color: 'rgba(147,166,192,.85)', mono: true });
      NET.text(ctx, api.t(s.ar, s.en), w / 2, h * 0.62, { size: 10.5, align: 'center', color: '#e8f0fa' });
      if (dup) NET.text(ctx, api.t('DAD: العنوان مستخدم بالفعل → A بياخد عنوان تاني', 'DAD: address already in use → A picks another'),
        w / 2, h - 10, { size: 10, align: 'center', color: '#ef6472' });
      else NET.text(ctx, api.t('مفيش broadcast — كله multicast', 'no broadcast at all — everything is multicast'),
        w / 2, h - 10, { size: 9.5, align: 'center', color: 'rgba(147,166,192,.75)' });

      mMsg.set(s.msg.split(' ')[0]);
      mDest.set(s.dest);
      mType.set(s.type);
      mState.set(dup ? api.t('تعارض', 'conflict') : api.t('سليم', 'ok'));
      fld.set([
        { k: 'ICMPv6', v: s.type },
        { k: api.t('الوجهة', 'dest'), v: s.dest },
        { k: 'hop limit', v: '255' },
        { k: 'DAD', v: dup ? api.t('فشل', 'failed') : api.t('تم', 'done') }
      ], api.t('الحقول', 'fields'));
    }

    api.ui.button(api.panel, { label: { ar: 'الخطوة التالية', en: 'Next message' }, onclick: function () {
      step = (step + 1) % 4; draw();
    }});
    api.ui.toggle(api.panel, {
      label: { ar: 'عنوان مكرر (DAD)', en: 'Duplicate address (DAD)' }, value: false,
      onLabel: { ar: 'موجود', en: 'present' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { dup = v; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> IPv6 مش بيصرخ على الكل. الرسائل بتتوجه لمجموعة معينة، فالجهاز اللي مش معني بالأمر مش بيتعطل.',
      '<b>Takeaway:</b> IPv6 does not shout at everyone. Messages are addressed to a specific group, so hosts with no business with them are not interrupted.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'slaac', num: 93, category: 'ipv6',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 3v6M12 9l4 4M12 9l-4 4"/><circle cx="12" cy="17" r="3"/></svg>',
  title: { ar: 'الجهاز بيعنون نفسه', en: 'The host addresses itself' },
  subtitle: { ar: 'SLAAC بدون سيرفر', en: 'Stateless autoconfiguration' },
  card: { ar: 'مفيش DHCP لازم. الراوتر بيعلن البادئة، والجهاز بيكمّل النص التاني بنفسه — وبيفحص إن العنوان مش مستخدم قبل ما يستخدمه.', en: 'No DHCP required. The router advertises the prefix and the host builds the second half itself, after checking nobody else holds it.' },
  fact: {
    ar: 'SLAAC (RFC 4862): الراوتر بيبعت Router Advertisement فيه البادئة (/64) وعلم A (autonomous). الجهاز بياخد البادئة ويكمّلها بمعرّف واجهة. الطريقة الحديثة: RFC 7217 بيولّد المعرّف من دالة hash على البادئة واسم الشبكة ومفتاح ثابت — فالعنوان ثابت للشبكة الواحدة وبيتغير مع البادئة، وده بيحمي الخصوصية أكتر من EUI-64 اللي بيكشف الـMAC. قبل الاستخدام، الجهاز بيعمل DAD (Neighbor Solicitation لعنوانه هو). لو فيه سيرفر DHCPv6، العلم M في الـRA بيقول للجهاز يستخدمه بدل SLAAC.',
    en: 'Stateless autoconfiguration (RFC 4862) starts with a Router Advertisement carrying the /64 prefix and the autonomous flag. The host takes the prefix and builds the interface identifier itself. The modern way, RFC 7217, derives that identifier from a hash of the prefix, the network name and a stable key, so the address is stable within a network but changes with the prefix, which protects privacy better than the older EUI-64 scheme that exposed the MAC address. Before use the host runs duplicate address detection with a Neighbor Solicitation for its own address. When a DHCPv6 server exists, the managed flag in the advertisement tells the host to use it instead.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين EUI-64 وRFC 7217 وشوف معرّف الواجهة بيتغير إزاي.',
    en: '<b>Try this:</b> switch between EUI-64 and RFC 7217 and watch the interface identifier change.'
  },
  schematic: true,
  source: { label: 'RFC 4862 (SLAAC), RFC 7217 (stable opaque IIDs), RFC 8415 (DHCPv6)', url: 'https://www.rfc-editor.org/rfc/rfc4862' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var mode = 'rfc7217';
    var mac = '02:1a:2b:3c:4d:5e';
    var prefix = '2001:db8:4a::/64';

    var mAddr = api.metric({ label: { ar: 'العنوان', en: 'Address' }, unit: '' });
    var mIid = api.metric({ label: { ar: 'طريقة المعرّف', en: 'IID method' }, unit: '' });
    var mDad = api.metric({ label: { ar: 'فحص التكرار', en: 'DAD' }, unit: '' });
    var mSrc = api.metric({ label: { ar: 'المصدر', en: 'Source' }, unit: '' });
    var fld = api.fields();

    function eui64(m) {
      var p = m.split(':').map(function (x) { return parseInt(x, 16); });
      p[0] = p[0] ^ 0x02;
      var h = p.slice(0, 3).map(function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
      var t = p.slice(3).map(function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
      return h + 'ff:fe' + t;
    }
    function hash64(s) {
      var h1 = 0x811c9dc5, out = '';
      for (var i = 0; i < s.length; i++) { h1 = (h1 ^ s.charCodeAt(i)) * 16777619 >>> 0; }
      var x = h1;
      for (var k = 0; k < 4; k++) {
        x = (x * 1103515245 + 12345) >>> 0;
        out += ('0000' + x.toString(16)).slice(-4);
      }
      return out.slice(0, 4) + ':' + out.slice(4, 8) + ':' + out.slice(8, 12) + ':' + out.slice(12, 16);
    }

    function build() {
      var iid = mode === 'eui64' ? eui64(mac) : hash64(prefix + '|' + mac + '|secret');
      var base = prefix.replace('/64', '');
      return { iid: iid, addr: base + iid.replace(/^0+(?=[0-9a-f])/g, '') };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var b = build();
      var y = h * 0.30;
      NET.dev(ctx, 60, y, 'router', { r: 14, color: '#7ed0ff', label: 'R' });
      NET.dev(ctx, w - 60, y, 'host', { r: 13, color: '#37d6c2', label: 'A' });
      NET.link(ctx, 78, y, w - 78, y, { color: 'rgba(120,160,200,.3)', width: 1.2 });
      NET.pkt(ctx, w * 0.34, y - 22, 'RA', { color: '#7ed0ff', w: 22, h: 13, size: 7 });

      var bx = 40, bw = w - 80, by = h * 0.46;
      ctx.fillStyle = 'rgba(20,34,52,.95)'; NET.rr(ctx, bx, by, bw, 34, 5); ctx.fill();
      ctx.fillStyle = 'rgba(126,208,255,.22)'; NET.rr(ctx, bx, by, bw * 0.5, 34, 5); ctx.fill();
      ctx.direction = 'ltr';
      NET.text(ctx, prefix.replace('/64', ''), bx + bw * 0.25, by + 22, { size: 10.5, align: 'center', color: '#7ed0ff', mono: true });
      NET.text(ctx, b.iid, bx + bw * 0.75, by + 22, { size: 10.5, align: 'center', color: '#37d6c2', mono: true });
      NET.text(ctx, api.t('بادئة من الراوتر', 'prefix from router'), bx + bw * 0.25, by - 8, { size: 8.5, align: 'center', color: 'rgba(147,166,192,.8)' });
      NET.text(ctx, api.t('معرّف من الجهاز', 'identifier from host'), bx + bw * 0.75, by - 8, { size: 8.5, align: 'center', color: 'rgba(147,166,192,.8)' });

      ctx.direction = 'ltr';
      NET.text(ctx, b.addr, w / 2, h * 0.80, { size: 13, align: 'center', color: '#f7b23f', mono: true });
      NET.text(ctx, mode === 'eui64' ? api.t('EUI-64: بيكشف الـMAC', 'EUI-64: exposes the MAC') : api.t('RFC 7217: ثابت وخاص', 'RFC 7217: stable and private'),
        w / 2, h - 10, { size: 9.5, align: 'center', color: mode === 'eui64' ? '#f7b23f' : '#5bd97a' });

      mAddr.set(b.addr.slice(-11));
      mIid.set(mode === 'eui64' ? 'EUI-64' : 'RFC 7217');
      mDad.set(api.t('نجح', 'passed'));
      mSrc.set('RA (A=1)');
      fld.set([
        { k: api.t('البادئة', 'prefix'), v: '/64' },
        { k: 'MAC', v: mac },
        { k: 'IID', v: b.iid },
        { k: 'DHCPv6', v: api.t('مش محتاج', 'not needed') }
      ], api.t('التفكيك', 'breakdown'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'طريقة المعرّف', en: 'Identifier method' },
      options: [{ value: 'eui64', label: 'EUI-64' }, { value: 'rfc7217', label: 'RFC 7217' }],
      value: mode, onchange: function (v) { mode = v; draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'شبكة تانية', en: 'Different network' }, onclick: function () {
      prefix = prefix === '2001:db8:4a::/64' ? '2001:db8:99::/64' : '2001:db8:4a::/64'; draw();
    }});

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الجهاز بقى بيعنون نفسه، لكنه مش بيعملها لوحده في الفراغ: البادئة جاية من الراوتر، والفحص بيمنع التصادم.',
      '<b>Takeaway:</b> The host addresses itself, but not in a vacuum: the prefix comes from the router and the duplicate check prevents collisions.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'dual-stack', num: 94, category: 'ipv6',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 17h16"/><circle cx="8" cy="12" r="2"/><circle cx="16" cy="12" r="2"/></svg>',
  title: { ar: 'الاتنين مع بعض', en: 'Both at once' },
  subtitle: { ar: 'Dual stack وNAT64', en: 'Dual stack and translation' },
  card: { ar: 'أغلب الشبكات مش IPv6 خالص ولا IPv4 خالص. الجهاز بيشيل الاتنين، وبيختار حسب الوجهة — والترجمة بتحصل عند الحدود.', en: 'Most networks are neither pure IPv6 nor pure IPv4. A host holds both and picks by destination, with translation only at the boundary.' },
  fact: {
    ar: 'Dual stack: الواجهة بتحمل عنوان IPv4 وعنوان IPv6، والـDNS بيرجّع الاثنين (A وAAAA)، والجهاز بيفضّل IPv6 لو الوجهة عندها عنوان v6 والمسار شغّال (RFC 6724). NAT64 (RFC 6146) بيسمح لجهاز IPv6-only يكلم سيرفر IPv4-only: بيحوّل البادئة 64:ff9b::/96 لعنوان IPv4 حقيقي، وDNS64 (RFC 6147) بيصنع سجل AAAA وهمي من الـA الحقيقي. الحلول الوسط: 464XLAT للجوال، وHappy Eyeballs (RFC 8305) بيجرب الاتنين بالتوازي ويفضل الأسرع عشان يمنع تأخير فشل v6.',
    en: 'In dual stack an interface holds both an IPv4 and an IPv6 address, DNS returns both A and AAAA records, and the host prefers IPv6 when the destination has one and the path works (RFC 6724). NAT64 (RFC 6146) lets an IPv6-only host reach an IPv4-only server by mapping the well-known prefix 64:ff9b::/96 onto a real IPv4 address, and DNS64 (RFC 6147) synthesises the matching AAAA record from the real A record. Mobile networks add 464XLAT, and Happy Eyeballs (RFC 8305) races both families so a broken IPv6 path does not add delay.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل مسار IPv6 وشوف Happy Eyeballs بينقذ الموقف إزاي.',
    en: '<b>Try this:</b> break the IPv6 path and watch Happy Eyeballs rescue the connection.'
  },
  schematic: true,
  source: { label: 'RFC 6724 (address selection), RFC 6146 (NAT64), RFC 6147 (DNS64), RFC 8305 (Happy Eyeballs)', url: 'https://www.rfc-editor.org/rfc/rfc6146' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var v6 = true, v4 = true, nat64 = false;

    var mPath = api.metric({ label: { ar: 'المسار المختار', en: 'Chosen path' }, unit: '' });
    var mWhy = api.metric({ label: { ar: 'السبب', en: 'Reason' }, unit: '' });
    var mLat = api.metric({ label: { ar: 'زمن الاتصال', en: 'Connect time' }, unit: 'ms' });
    var mRes = api.metric({ label: { ar: 'النتيجة', en: 'Result' }, unit: '' });
    var fld = api.fields();

    function pick() {
      if (v6) return { path: 'IPv6', lat: 38, ok: true, why: api.t('تفضيل RFC 6724', 'RFC 6724 preference') };
      if (v4) return { path: 'IPv4', lat: 44, ok: true, why: api.t('رجوع تلقائي', 'fallback') };
      if (nat64) return { path: 'NAT64', lat: 61, ok: true, why: api.t('ترجمة عند الحدود', 'translation at boundary') };
      return { path: '—', lat: 0, ok: false, why: api.t('مفيش مسار', 'no path') };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var p = pick();
      var y6 = h * 0.26, y4 = h * 0.52;
      var x0 = 46, x1 = w - 46;

      // مسار IPv6
      NET.text(ctx, 'IPv6', x0 + 10, y6 - 12, { size: 9.5, color: v6 ? '#37d6c2' : '#6b809b', mono: true });
      NET.link(ctx, x0 + 34, y6, x1 - 34, y6, { color: v6 ? 'rgba(55,214,194,.7)' : 'rgba(107,128,155,.35)', width: v6 ? 2 : 1.2, dash: !v6 });
      // مسار IPv4
      NET.text(ctx, 'IPv4', x0 + 10, y4 - 12, { size: 9.5, color: v4 ? '#f7b23f' : '#6b809b', mono: true });
      NET.link(ctx, x0 + 34, y4, x1 - 34, y4, { color: v4 ? 'rgba(247,178,63,.7)' : 'rgba(107,128,155,.35)', width: v4 ? 2 : 1.2, dash: !v4 });

      NET.dev(ctx, x0 + 12, (y6 + y4) / 2, 'host', { r: 14, color: '#e8f0fa', label: api.t('جهاز', 'host') });
      NET.dev(ctx, x1 - 12, (y6 + y4) / 2, 'cloud', { r: 16, color: p.ok ? '#5bd97a' : '#ef6472', label: api.t('سيرفر', 'server') });
      if (nat64 && !v6) {
        var nx = w * 0.58;
        ctx.strokeStyle = 'rgba(126,208,255,.7)'; ctx.lineWidth = 1.4;
        NET.rr(ctx, nx - 26, y4 - 14, 52, 28, 5); ctx.stroke();
        ctx.direction = 'ltr';
        NET.text(ctx, 'NAT64', nx, y4 + 4, { size: 8.5, align: 'center', color: '#7ed0ff', mono: true });
      }
      if (p.ok) NET.pkt(ctx, w * 0.5, (p.path === 'IPv4' ? y4 : y6) - 20, '▸', { color: '#5bd97a', w: 12, h: 12 });

      NET.text(ctx, p.ok ? api.t('اتصال بـ', 'connected over ') + p.path : api.t('الاتصال فشل', 'connection failed'),
        w / 2, h * 0.72, { size: 12, align: 'center', color: p.ok ? '#5bd97a' : '#ef6472' });
      NET.text(ctx, api.t('DNS بيرجّع A وAAAA — الجهاز بيختار', 'DNS returns A and AAAA, the host chooses'),
        w / 2, h - 10, { size: 9, align: 'center', color: 'rgba(147,166,192,.7)' });

      mPath.set(p.path);
      mWhy.set(p.why);
      mLat.set(String(p.lat));
      mRes.set(p.ok ? api.t('نجح', 'ok') : api.t('فشل', 'fail'));
      fld.set([
        { k: 'A', v: v4 ? '203.0.113.9' : '—' },
        { k: 'AAAA', v: v6 ? '2001:db8::9' : '—' },
        { k: api.t('التفضيل', 'preference'), v: 'RFC 6724' },
        { k: api.t('الترجمة', 'translation'), v: nat64 ? '64:ff9b::/96' : '—' }
      ], api.t('الاختيار', 'selection'));
    }

    api.ui.toggle(api.panel, { label: { ar: 'مسار IPv6', en: 'IPv6 path' }, value: true,
      onLabel: { ar: 'شغّال', en: 'up' }, offLabel: { ar: 'مقفول', en: 'down' },
      onchange: function (v) { v6 = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'مسار IPv4', en: 'IPv4 path' }, value: true,
      onLabel: { ar: 'شغّال', en: 'up' }, offLabel: { ar: 'مقفول', en: 'down' },
      onchange: function (v) { v4 = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'NAT64 على الحدود', en: 'NAT64 at boundary' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { nat64 = v; draw(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الانتقال مش ليلة وضحاها. الجهاز بيشيل الاتنين، والترجمة بتفضل على الحدود بدل ما تتوزع في الشبكة كلها.',
      '<b>Takeaway:</b> Migration is not overnight. Hosts hold both families and translation stays at the boundary instead of spreading through the network.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'qos-dscp', num: 95, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 16h4l3-9 4 13 3-7h4"/></svg>',
  title: { ar: 'مين يستنى ومين يعدي', en: 'Who waits, who goes' },
  subtitle: { ar: 'التصنيف وDSCP', en: 'Classification and DSCP' },
  card: { ar: 'الشبكة المزدحمة مش بتساوي بين كل الحزم. الحزمة بتتحمل علامة في رأس IP تقول لأولوية إيه، والراوتر بيستخدم العلامة دي في الطابور.', en: 'A congested network does not treat every packet alike. A packet carries a mark in its IP header that says what priority it deserves, and routers queue by that mark.' },
  fact: {
    ar: 'حقل ToS القديم بقى Differentiated Services (DS) في RFC 2474: 6 بت DSCP + 2 بت ECN. أشهر القيم: EF (46) للصوت، AF41 (34) للفيديو، AF11 (10) للبيانات المهمة، وCS0/Default (0) للباقي. الراوتر بيعمل classify ثم mark ثم queue ثم schedule. الـPHB ثلاث فئات: Expedited Forwarding (طابور أولوية ضيق)، Assured Forwarding (4 طوابير × 3 نسب إسقاط)، وClass Selector للتوافق. علامة DSCP محلية للنطاق — مفيش SLA عالمي، والـtrust boundary هي اللي بتحدد مين يحق له يعلّم.',
    en: 'The old type-of-service byte became the differentiated services field in RFC 2474: six bits of DSCP plus two bits of ECN. Common values are EF (46) for voice, AF41 (34) for video, AF11 (10) for business data and CS0 (0) for everything else. A router classifies, marks, queues and schedules. There are three per-hop behaviours: expedited forwarding on a shallow strict queue, assured forwarding across four classes and three drop precedences, and class selector for backward compatibility. DSCP is meaningful only inside one domain, there is no global guarantee, and the trust boundary decides who is allowed to set the mark.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> زوّد الحمل لـ100% وشوف الصوت بيعدي والملفات بتتأخر.',
    en: '<b>Try this:</b> raise load to 100% and watch voice pass while file transfers wait.'
  },
  schematic: true,
  source: { label: 'RFC 2474 (DS field), RFC 2597 (AF), RFC 3246 (EF), RFC 3168 (ECN)', url: 'https://www.rfc-editor.org/rfc/rfc2474' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var load = 80, trust = true;

    var mVoice = api.metric({ label: { ar: 'الصوت', en: 'Voice' }, unit: 'ms' });
    var mVideo = api.metric({ label: { ar: 'الفيديو', en: 'Video' }, unit: 'ms' });
    var mData = api.metric({ label: { ar: 'البيانات', en: 'Data' }, unit: 'ms' });
    var mDrop = api.metric({ label: { ar: 'إسقاط', en: 'Drops' }, unit: '%' });
    var fld = api.fields();

    function q() {
      var c = Math.max(0, load - 40) / 60; // 0..1 ازدحام
      if (!trust) return { v: 60 + 300 * c, vi: 80 + 400 * c, d: 100 + 600 * c, drop: 8 * c };
      return { v: 8 + 14 * c, vi: 20 + 60 * c, d: 40 + 420 * c, drop: 3 * c };
    }

    function bar(ctx, x, y, w, label, val, max, color) {
      ctx.fillStyle = 'rgba(12,22,36,.9)'; NET.rr(ctx, x, y, w, 14, 3); ctx.fill();
      var frac = Math.min(1, val / max);
      ctx.fillStyle = color; ctx.globalAlpha = 0.55;
      NET.rr(ctx, x, y, Math.max(3, w * frac), 14, 3); ctx.fill(); ctx.globalAlpha = 1;
      ctx.strokeStyle = color; ctx.lineWidth = 1; NET.rr(ctx, x, y, w, 14, 3); ctx.stroke();
      NET.text(ctx, label, x - 8, y + 11, { size: 9.5, align: 'right', color: '#e8f0fa' });
      ctx.direction = 'ltr';
      NET.text(ctx, Math.round(val) + ' ms', x + w + 8, y + 11, { size: 9.5, color: 'rgba(147,166,192,.9)', mono: true });
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var r = q();
      var x = w * 0.22, bw = w * 0.56;
      bar(ctx, x, h * 0.22, bw, 'EF 46 ' + api.t('صوت', 'voice'), r.v, 700, '#5bd97a');
      bar(ctx, x, h * 0.40, bw, 'AF41 ' + api.t('فيديو', 'video'), r.vi, 700, '#37d6c2');
      bar(ctx, x, h * 0.58, bw, 'CS0 ' + api.t('بيانات', 'data'), r.d, 700, '#f7b23f');
      ctx.direction = 'ltr';
      NET.text(ctx, api.t('الحمل', 'load') + ' ' + load + '%', w / 2, h * 0.10, { size: 10.5, align: 'center', color: load > 85 ? '#ef6472' : '#e8f0fa', mono: true });
      NET.text(ctx, trust ? api.t('العلامات موثوقة عند الحد', 'marks trusted at the boundary')
        : api.t('علامات مزيّفة — الكل بيعلّم نفسه EF', 'spoofed marks — everyone claims EF'),
        w / 2, h - 10, { size: 9.5, align: 'center', color: trust ? '#5bd97a' : '#ef6472' });

      mVoice.set(String(Math.round(r.v)));
      mVideo.set(String(Math.round(r.vi)));
      mData.set(String(Math.round(r.d)));
      mDrop.set(r.drop.toFixed(1));
      fld.set([
        { k: 'DSCP', v: '6 bit' },
        { k: 'ECN', v: '2 bit' },
        { k: api.t('الطوابير', 'queues'), v: '4' },
        { k: api.t('حد الثقة', 'trust boundary'), v: trust ? 'access' : 'none' }
      ], api.t('الحقل', 'the field'));
    }

    api.ui.slider(api.panel, { label: { ar: 'الحمل على الوصلة', en: 'Link load' }, min: 10, max: 100, step: 5, value: load,
      format: function (v) { return v + '%'; }, oninput: function (v) { load = v; draw(); } });
    api.ui.toggle(api.panel, { label: { ar: 'الثقة في العلامات', en: 'Trust the marks' }, value: true,
      onLabel: { ar: 'موثوقة', en: 'trusted' }, offLabel: { ar: 'مزيّفة', en: 'spoofed' },
      onchange: function (v) { trust = v; draw(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QoS مش سحر، هو ترتيب أولويات في طابور. لو مفيش حد بيحمي العلامات، الكل هيعلّم نفسه أولوية عالية والأولوية بتفقد معناها.',
      '<b>Takeaway:</b> QoS is not magic, it is priority ordering in a queue. Without a boundary that polices the marks, everyone claims the top priority and priority stops meaning anything.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'queueing', num: 96, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="9" width="5" height="6" rx="1"/><rect x="10" y="9" width="5" height="6" rx="1"/><rect x="17" y="9" width="4" height="6" rx="1"/></svg>',
  title: { ar: 'الطابور اللي بيخنق الشبكة', en: 'The queue that strangles' },
  subtitle: { ar: 'FIFO وأولوية وWFQ وbufferbloat', en: 'FIFO, priority, WFQ and bufferbloat' },
  card: { ar: 'كل راووتر بيحط الحزم في طابور. شكل الطابور هو اللي بيحدد مين بيتأخر — ومخزن كبير جدًا بيخلي التأخير يوصل لثانية كاملة.', en: 'Every router queues packets. The queue discipline decides who waits, and a buffer that is too big can push delay to a full second.' },
  fact: {
    ar: 'الطوابير: FIFO (بسيط، مفيش عدالة)، Priority Queueing (طابور أعلى بياخد كل حاجة لحد ما يفضى — تجويع)، WFQ (تقسيم حسب وزن، بيحمي التدفقات الصغيرة)، CBWFQ/LLQ (طوابير فئات + طابور صوت منخفض التأخير)، وFQ-CoDel (RFC 8290) اللي بيحارب bufferbloat. Bufferbloat: مخزن كبير بيمنع الإسقاط لكن بيخلي الطابور يطول فيبقى التأخير عالي (مئات المللي ثانية) — والحل AQM زي RED/CoDel بيبدأ يسقط قبل الامتلاء عشان يبعت إشارة للمرسل يهدي. قاعدة الحجم الشائعة: BDP = bandwidth × RTT.',
    en: 'The common disciplines are FIFO, which is simple and unfair; priority queueing, where the top queue drains first and can starve the rest; weighted fair queueing, which shares by weight and protects small flows; class-based queueing with a low-latency queue for voice; and FQ-CoDel (RFC 8290), which fights bufferbloat. Bufferbloat happens when an oversized buffer avoids drops but lets the queue grow, pushing delay into the hundreds of milliseconds. Active queue management such as RED or CoDel starts dropping before the buffer fills so senders back off. Buffer sizing starts from the bandwidth-delay product.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> كبّر المخزن لـ2 ميجا وشوف التأخير بينفجر.',
    en: '<b>Try this:</b> grow the buffer to 2 MB and watch delay explode.'
  },
  schematic: true,
  source: { label: 'RFC 8290 (FQ-CoDel), RFC 2309 (AQM), RFC 1633 (integrated services background)', url: 'https://www.rfc-editor.org/rfc/rfc8290' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var discipline = 'fifo', bufferKB = 256, rate = 10;

    var mDelay = api.metric({ label: { ar: 'التأخير', en: 'Delay' }, unit: 'ms' });
    var mDepth = api.metric({ label: { ar: 'عمق الطابور', en: 'Queue depth' }, unit: 'pkt' });
    var mDrop = api.metric({ label: { ar: 'الإسقاط', en: 'Drops' }, unit: '%' });
    var mFair = api.metric({ label: { ar: 'العدالة', en: 'Fairness' }, unit: '' });
    var fld = api.fields();

    function sim() {
      var maxPkts = Math.round(bufferKB * 1024 / 1500);
      var depth, delay, drop, fair;
      if (discipline === 'fifo') { depth = maxPkts * 0.92; drop = 0.4; fair = api.t('ضعيفة', 'weak'); }
      else if (discipline === 'priority') { depth = maxPkts * 0.55; drop = 1.2; fair = api.t('معدومة', 'none'); }
      else if (discipline === 'wfq') { depth = maxPkts * 0.34; drop = 0.6; fair = api.t('جيدة', 'good'); }
      else { depth = Math.min(maxPkts * 0.10, 18); drop = 0.9; fair = api.t('جيدة', 'good'); }
      delay = (depth * 1500 * 8) / (rate * 1e6) * 1000;
      return { depth: Math.round(depth), delay: delay, drop: drop, fair: fair };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var s = sim();
      var y = h * 0.34, x0 = 40, x1 = w - 40;
      // أنبوب الدخول
      NET.link(ctx, x0, y, w * 0.28, y, { color: 'rgba(247,178,63,.6)', width: 3 });
      // الطابور
      var qx = w * 0.30, qw = w * 0.40;
      ctx.strokeStyle = 'rgba(120,160,200,.5)'; ctx.lineWidth = 1.3;
      ctx.strokeRect(qx, y - 22, qw, 44);
      var n = Math.min(30, Math.round(s.depth / 4) + 2);
      for (var i = 0; i < n; i++) {
        ctx.fillStyle = discipline === 'codel' ? (i > n - 4 ? 'rgba(239,100,114,.85)' : 'rgba(55,214,194,.7)') : 'rgba(126,208,255,.7)';
        NET.rr(ctx, qx + 6 + (i % 15) * (qw / 16), y - 16 + Math.floor(i / 15) * 18, qw / 18, 12, 2); ctx.fill();
      }
      NET.link(ctx, w * 0.70, y, x1, y, { color: 'rgba(91,217,122,.6)', width: 2 });
      NET.text(ctx, api.t('داخل', 'in'), x0 + 10, y - 12, { size: 9, color: 'rgba(147,166,192,.8)' });
      NET.text(ctx, api.t('خارج', 'out'), x1 - 24, y - 12, { size: 9, color: 'rgba(147,166,192,.8)' });

      var bx = 40, bw = w - 80, by = h * 0.66;
      ctx.fillStyle = 'rgba(12,22,36,.95)'; NET.rr(ctx, bx, by, bw, 18, 4); ctx.fill();
      var frac = Math.min(1, s.delay / 1200);
      ctx.fillStyle = s.delay > 300 ? 'rgba(239,100,114,.55)' : 'rgba(91,217,122,.5)';
      NET.rr(ctx, bx, by, Math.max(4, bw * frac), 18, 4); ctx.fill();
      ctx.direction = 'ltr';
      NET.text(ctx, api.t('التأخير', 'delay') + ' ' + Math.round(s.delay) + ' ms', bx + 6, by + 13, { size: 9.5, color: '#e8f0fa' });
      NET.text(ctx, s.delay > 300 ? api.t('bufferbloat', 'bufferbloat') : api.t('طابور صحي', 'healthy queue'),
        w / 2, h - 10, { size: 10, align: 'center', color: s.delay > 300 ? '#ef6472' : '#5bd97a' });

      mDelay.set(String(Math.round(s.delay)));
      mDepth.set(String(s.depth));
      mDrop.set(s.drop.toFixed(1));
      mFair.set(s.fair);
      fld.set([
        { k: api.t('المخزن', 'buffer'), v: bufferKB + ' KB' },
        { k: api.t('السرعة', 'rate'), v: rate + ' Mbps' },
        { k: 'BDP', v: Math.round(rate * 1e6 * 0.05 / 8 / 1024) + ' KB' },
        { k: api.t('التخصص', 'discipline'), v: discipline.toUpperCase() }
      ], api.t('الطابور', 'the queue'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'نظام الطابور', en: 'Queue discipline' },
      options: [{ value: 'fifo', label: 'FIFO' }, { value: 'priority', label: api.t('أولوية', 'Priority') },
                { value: 'wfq', label: 'WFQ' }, { value: 'codel', label: 'FQ-CoDel' }],
      value: discipline, onchange: function (v) { discipline = v; draw(); }
    });
    api.ui.slider(api.panel, { label: { ar: 'حجم المخزن', en: 'Buffer size' }, min: 16, max: 4096, step: 16, value: bufferKB,
      format: function (v) { return v + ' KB'; }, oninput: function (v) { bufferKB = v; draw(); } });
    api.ui.slider(api.panel, { label: { ar: 'سرعة الوصلة', en: 'Link rate' }, min: 1, max: 100, step: 1, value: rate,
      format: function (v) { return v + ' Mbps'; }, oninput: function (v) { rate = v; draw(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الطابور مش تفصيلة تنفيذية. مخزن كبير بيحمي من الإسقاط وبيخلق تأخير أسوأ منه — عشان كده AQM بيسقط بدري عن قصد.',
      '<b>Takeaway:</b> Queueing is not an implementation detail. A big buffer prevents drops and creates a worse delay, which is why active queue management drops early on purpose.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'sdn', num: 97, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="3" width="16" height="6" rx="1"/><rect x="4" y="15" width="16" height="6" rx="1"/><path d="M12 9v6"/></svg>',
  title: { ar: 'العقل فوق والجسم تحت', en: 'Brain above, body below' },
  subtitle: { ar: 'Software-defined networking', en: 'Software-defined networking' },
  card: { ar: 'في الشبكة التقليدية كل جهاز بيقرر لوحده. في SDN القرار بيتشال لمتحكم مركزي، والأجهزة بتنفذ بس.', en: 'In a traditional network every device decides for itself. In SDN the decision moves to a central controller and devices only forward.' },
  fact: {
    ar: 'SDN بيفصل control plane (القرار: المسار، السياسة) عن data plane (التنفيذ: تمرير الحزمة). المتحكم بيبني view كامل للشبكة ويحط قواعد في الأجهزة عن طريق واجهة زي OpenFlow (أو NETCONF/YANG، أو gNMI). المزايا: سياسة واحدة لكل الشبكة بدل إعداد لكل جهاز، وتغيير فوري. العيوب: نقطة فشل مركزية لازم تكون redundant، وزمن انتشار السياسة، وحدود الأجهزة (TCAM). عمليًا النموذج الغالب هجين: تحت متحكم مركزي، والبروتوكولات الموزعة (BGP/OSPF) لسه شغالة.',
    en: 'Software-defined networking separates the control plane, which decides paths and policy, from the data plane, which forwards packets. The controller builds a whole-network view and installs rules into devices through an interface such as OpenFlow, NETCONF with YANG, or gNMI. The gain is one policy for the whole network instead of per-device configuration, and instant change. The costs are a central point that must be made redundant, policy propagation delay, and hardware limits such as table space. In practice most networks are hybrid: a controller on top while distributed protocols still run underneath.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل المتحكم وشوف الشبكة بتكمل بالسلوك التقليدي ولا بتقف.',
    en: '<b>Try this:</b> kill the controller and see whether the network keeps forwarding on its fallback rules or stops.'
  },
  schematic: true,
  source: { label: 'OpenFlow Switch Specification 1.5, RFC 7149 (SDN), RFC 6241 (NETCONF)', url: 'https://www.rfc-editor.org/rfc/rfc7149' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var mode = 'sdn', ctrl = true;

    var mPlane = api.metric({ label: { ar: 'القرار', en: 'Decisions' }, unit: '' });
    var mRules = api.metric({ label: { ar: 'القواعد', en: 'Rules' }, unit: '' });
    var mLat = api.metric({ label: { ar: 'زمن التغيير', en: 'Change time' }, unit: 's' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var sdn = mode === 'sdn';
      var cy = h * 0.20;
      if (sdn) {
        NET.dev(ctx, w / 2, cy, 'server', { r: 16, color: ctrl ? '#37d6c2' : '#ef6472', label: api.t('متحكم', 'controller') });
        for (var i = 0; i < 4; i++) {
          var sx = w * (0.18 + i * 0.21);
          ctx.strokeStyle = ctrl ? 'rgba(55,214,194,.55)' : 'rgba(107,128,155,.3)';
          ctx.lineWidth = 1.2; ctx.setLineDash(ctrl ? [] : [4, 4]);
          ctx.beginPath(); ctx.moveTo(w / 2, cy + 20); ctx.lineTo(sx, h * 0.52); ctx.stroke();
          ctx.setLineDash([]);
          NET.dev(ctx, sx, h * 0.60, 'switch', { r: 12, color: ctrl ? '#7ed0ff' : '#f7b23f', label: 'S' + (i + 1) });
        }
      } else {
        for (var j = 0; j < 4; j++) {
          var dx = w * (0.18 + j * 0.21);
          NET.dev(ctx, dx, h * 0.34, 'switch', { r: 13, color: '#7ed0ff', label: 'S' + (j + 1) });
          if (j < 3) NET.link(ctx, dx + 14, h * 0.34, w * (0.18 + (j + 1) * 0.21) - 14, h * 0.34, { color: 'rgba(120,160,200,.35)', width: 1.2 });
        }
        NET.text(ctx, api.t('كل جهاز بيقرر لوحده', 'every device decides alone'), w / 2, h * 0.16, { size: 10, align: 'center', color: 'rgba(147,166,192,.85)' });
      }
      var ok = sdn ? ctrl : true;
      NET.text(ctx, sdn ? (ctrl ? api.t('سياسة واحدة لكل الشبكة', 'one policy for the whole network')
        : api.t('المتحكم ساقط — القواعد القديمة بس', 'controller down — stale rules only'))
        : api.t('إعداد لكل جهاز على حدة', 'configured one device at a time'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: ok ? '#5bd97a' : '#ef6472' });

      mPlane.set(sdn ? api.t('مركزي', 'central') : api.t('موزّع', 'distributed'));
      mRules.set(sdn ? '512' : '0');
      mLat.set(sdn ? '2' : '240');
      mState.set(ok ? api.t('سليم', 'ok') : api.t('متدهور', 'degraded'));
      fld.set([
        { k: 'southbound', v: sdn ? 'OpenFlow' : 'CLI' },
        { k: 'northbound', v: sdn ? 'REST' : '—' },
        { k: api.t('الرؤية', 'visibility'), v: sdn ? api.t('كاملة', 'global') : api.t('محلية', 'local') },
        { k: api.t('النسخ الاحتياطي', 'redundancy'), v: sdn ? api.t('لازم', 'required') : 'N/A' }
      ], api.t('المستويان', 'the planes'));
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'النموذج', en: 'Model' },
      options: [{ value: 'classic', label: api.t('تقليدي', 'Traditional') }, { value: 'sdn', label: 'SDN' }],
      value: mode, onchange: function (v) { mode = v; draw(); }
    });
    api.ui.toggle(api.panel, { label: { ar: 'المتحكم شغّال', en: 'Controller up' }, value: true,
      onLabel: { ar: 'شغّال', en: 'up' }, offLabel: { ar: 'ساقط', en: 'down' },
      onchange: function (v) { ctrl = v; draw(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SDN بيجمّع القرار في مكان واحد، وده بيدي رؤية وسرعة، وبيفرض في المقابل نقطة فشل لازم تتغطى.',
      '<b>Takeaway:</b> SDN gathers decisions in one place, which buys visibility and speed and imposes a failure point that has to be covered.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'config-drift', num: 98, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h9M4 12h13M4 18h7"/><circle cx="18" cy="6" r="2"/><circle cx="20" cy="18" r="2"/></svg>',
  title: { ar: 'الانحراف الصامت', en: 'The silent drift' },
  subtitle: { ar: 'التغيير اليدوي والالتقاط الآلي', en: 'Manual change and automation' },
  card: { ar: 'الشبكة اللي بتتعدل بالإيد بتبتعد عن التصميم حتة صغيرة كل مرة. الانحراف مش بيبان لحد ما حاجة توقع.', en: 'A network edited by hand drifts from its design a little at a time. The drift stays invisible until something breaks.' },
  fact: {
    ar: 'Configuration drift: كل تعديل يدوي (منفذ اتفتح، VLAN اتضاف، ACL اتعدل في نص الليل) بيخلي الجهاز مختلف عن المصدر الرسمي. الحل مش "متعدلش"، الحل إن المصدر يبقى في git، والتغيير يمشي في مسار: مراجعة → اختبار في معمل → نشر → تحقق. الأدوات: Ansible، Terraform، NAPALM، أو NETCONF/YANG (RFC 6241) للتحقق من الحالة، و`show run` مقابل الملف المتوقع. الفحص الدوري بيكشف الانحراف قبل ما يتحول لحادثة، والـintent-based approach بيقارن "إيه اللي المفروض" بـ"إيه اللي موجود".',
    en: 'Configuration drift means every hand edit, a port opened, a VLAN added, an access list changed at midnight, leaves a device different from the official source. The answer is not to stop changing things; it is to keep the source in git and send each change down a path of review, a lab test, a rollout and a verification. Tools include Ansible, Terraform, NAPALM and NETCONF with YANG (RFC 6241) for state checks, comparing the running configuration against the expected file. A periodic comparison finds drift before it becomes an incident, and an intent-based approach compares what should be with what is.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اعمل تعديل يدوي وشوف الفحص بيكشف الفرق.',
    en: '<b>Try this:</b> make a hand edit and watch the check find the difference.'
  },
  schematic: true,
  source: { label: 'RFC 6241 (NETCONF), RFC 8342 (network management datastores), Ansible network modules', url: 'https://www.rfc-editor.org/rfc/rfc6241' },

  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    var drift = 0, scanned = false;
    var baseline = [
      { k: 'interface Gi1/0/1', v: 'switchport access vlan 10' },
      { k: 'interface Gi1/0/2', v: 'switchport access vlan 10' },
      { k: 'vlan 10', v: 'name users' },
      { k: 'spanning-tree', v: 'mode rapid-pvst' }
    ];

    var mDrift = api.metric({ label: { ar: 'انحراف', en: 'Drift' }, unit: '' });
    var mDev = api.metric({ label: { ar: 'الأجهزة', en: 'Devices' }, unit: '' });
    var mLast = api.metric({ label: { ar: 'آخر فحص', en: 'Last check' }, unit: '' });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' }, unit: '' });
    var fld = api.fields();

    function live() {
      var out = baseline.map(function (r) { return { k: r.k, v: r.v, same: true }; });
      if (drift >= 1) out[1] = { k: 'interface Gi1/0/2', v: 'switchport access vlan 99', same: false };
      if (drift >= 2) out.push({ k: 'ip http server', v: 'enabled', same: false });
      return out;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var rows = live();
      var y0 = h * 0.14, lh = Math.min(20, (h - y0 - 30) / rows.length);
      for (var i = 0; i < rows.length; i++) {
        var r = rows[i], y = y0 + i * lh;
        ctx.fillStyle = r.same ? 'rgba(20,34,52,.85)' : 'rgba(239,100,114,.14)';
        NET.rr(ctx, 30, y, w - 60, lh - 3, 3); ctx.fill();
        ctx.strokeStyle = r.same ? 'rgba(120,160,200,.18)' : 'rgba(239,100,114,.6)';
        ctx.lineWidth = 1; NET.rr(ctx, 30, y, w - 60, lh - 3, 3); ctx.stroke();
        ctx.direction = 'ltr';
        NET.text(ctx, r.k, 40, y + lh * 0.66, { size: 9.5, color: r.same ? '#93a6c0' : '#ef6472', mono: true });
        NET.text(ctx, r.v, w - 40, y + lh * 0.66, { size: 9.5, align: 'right', color: r.same ? '#e8f0fa' : '#ef6472', mono: true });
      }
      NET.text(ctx, scanned ? (drift ? api.t('انحراف مكتشف', 'drift detected') : api.t('مطابق للمصدر', 'matches the source'))
        : api.t('لسه ما فحصتش', 'not checked yet'),
        w / 2, h - 8, { size: 10.5, align: 'center', color: scanned ? (drift ? '#ef6472' : '#5bd97a') : 'rgba(147,166,192,.7)' });

      mDrift.set(scanned ? String(drift) : '?');
      mDev.set('1');
      mLast.set(scanned ? api.t('الآن', 'now') : '—');
      mState.set(scanned ? (drift ? api.t('منحرف', 'drifted') : api.t('سليم', 'clean')) : api.t('غير معروف', 'unknown'));
      fld.set([
        { k: 'git', v: 'main' },
        { k: api.t('المصدر', 'source'), v: 'expected.conf' },
        { k: api.t('الفرق', 'diff'), v: scanned ? String(drift) : '—' },
        { k: 'NETCONF', v: api.t('مفعّل', 'on') }
      ], api.t('التحقق', 'verification'));
    }

    api.ui.button(api.panel, { label: { ar: 'تعديل يدوي على الجهاز', en: 'Hand edit a device' }, onclick: function () {
      drift = Math.min(2, drift + 1); draw();
    }});
    api.ui.button(api.panel, { label: { ar: 'افحص مقابل المصدر', en: 'Compare with the source' }, onclick: function () {
      scanned = true; draw();
    }});
    api.ui.button(api.panel, { label: { ar: 'طبّق المصدر', en: 'Apply the source' }, onclick: function () {
      drift = 0; scanned = true; draw();
    }});

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الانحراف مش خطأ واحد كبير، هو شوية تعديلات صغيرة محدش شافها. المصدر في git والفحص الدوري هما اللي بيخلوه مرئي.',
      '<b>Takeaway:</b> Drift is not one big mistake but a series of small edits nobody saw. A source in git and a regular comparison are what make it visible.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'vxlan', num: 99, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="4" width="18" height="7" rx="1"/><rect x="3" y="13" width="18" height="7" rx="1"/><path d="M8 11v2M16 11v2"/></svg>',
  title: { ar: 'شبكة جوّه شبكة', en: 'A network inside a network' },
  subtitle: { ar: 'VXLAN والتغليف', en: 'VXLAN and encapsulation' },
  card: { ar: 'VXLAN بياخد إطار Ethernet كامل ويحطه جوّه UDP. الطبقة الثانية بتسافر عبر طبقة ثالثة — بس كل بايت تغليف بيتدفع من الحمولة.', en: 'VXLAN wraps a whole Ethernet frame inside UDP, so layer two travels over layer three, and every encapsulation byte comes out of the payload.' },
  fact: {
    ar: 'VXLAN (RFC 7348) بيغلف إطار L2 في: UDP (منفذ 4789) + رأس VXLAN 8 بايت (فيه VNI 24 بت = 16 مليون شبكة) + رأس IP خارجي + رأس Ethernet خارجي. الحمولة الفعلية = MTU 1500 − 50 بايت تغليف = 1450، ولو تحتيه VLAN tag كمان تنزل لـ1446. عشان كده الشبكة الفيزيائية لازم MTU 1550+ أو تجزئة. الـVTEP هو الطرف اللي بيغلف ويفك، والـunderlay لازم يوصل بينهم. نفس الفكرة في Geneve وGRE وIPsec.',
    en: 'VXLAN (RFC 7348) wraps a layer-2 frame in UDP on port 4789 with an 8-byte header carrying a 24-bit VNI, which allows about sixteen million segments, plus an outer IP header and an outer Ethernet header. The usable payload is 1500 minus roughly 50 bytes of overhead, about 1450, and a VLAN tag underneath takes it to 1446. The physical network therefore needs an MTU of 1550 or more, or fragmentation. The VTEP is the endpoint that encapsulates and decapsulates, and the underlay must connect the VTEPs. Geneve, GRE and IPsec follow the same idea.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> خلي الـMTU 1500 وشوف الحزم الكبيرة بتتفكك.',
    en: '<b>Try this:</b> leave the underlay MTU at 1500 and watch large packets fragment.'
  },
  schematic: true,
  source: { label: 'RFC 7348 (VXLAN), RFC 8926 (Geneve), RFC 2784 (GRE)', url: 'https://www.rfc-editor.org/rfc/rfc7348' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var underlayMtu = 1500, payload = 1400;

    var mOver = api.metric({ label: { ar: 'التغليف', en: 'Overhead' }, unit: 'B' });
    var mTotal = api.metric({ label: { ar: 'الحجم الكلي', en: 'On the wire' }, unit: 'B' });
    var mFrag = api.metric({ label: { ar: 'تجزئة', en: 'Fragments' }, unit: '' });
    var mEff = api.metric({ label: { ar: 'الكفاءة', en: 'Efficiency' }, unit: '%' });
    var fld = api.fields();

    var OVER = [
      { n: 'Ethernet', b: 14, c: 'rgba(120,160,200,.55)' },
      { n: 'IP', b: 20, c: 'rgba(126,208,255,.6)' },
      { n: 'UDP', b: 8, c: 'rgba(55,214,194,.6)' },
      { n: 'VXLAN', b: 8, c: 'rgba(247,178,63,.65)' },
      { n: 'inner Eth', b: 14, c: 'rgba(147,166,192,.5)' }
    ];

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var over = OVER.reduce(function (a, x) { return a + x.b; }, 0);
      var total = payload + over;
      var frag = total > underlayMtu ? Math.ceil(total / underlayMtu) : 1;
      var x = 30, y = h * 0.30, bw = w - 60, totalBytes = Math.max(total, underlayMtu);
      var cur = x;
      for (var i = 0; i < OVER.length; i++) {
        var o = OVER[i], sw = bw * (o.b / totalBytes);
        ctx.fillStyle = o.c; NET.rr(ctx, cur, y, Math.max(2, sw), 30, 2); ctx.fill();
        if (sw > 26) {
          ctx.direction = 'ltr';
          NET.text(ctx, o.n, cur + sw / 2, y + 19, { size: 7.5, align: 'center', color: '#0b1626', mono: true });
        }
        cur += sw;
      }
      var pw = bw * (payload / totalBytes);
      ctx.fillStyle = 'rgba(91,217,122,.4)'; ctx.strokeStyle = 'rgba(91,217,122,.9)'; ctx.lineWidth = 1.2;
      NET.rr(ctx, cur, y, pw, 30, 2); ctx.fill(); ctx.stroke();
      NET.text(ctx, api.t('الحمولة', 'payload') + ' ' + payload, cur + pw / 2, y + 19, { size: 8.5, align: 'center', color: '#dff5e4' });

      // خط الـMTU
      var mx = x + bw * (underlayMtu / totalBytes);
      ctx.strokeStyle = frag > 1 ? '#ef6472' : 'rgba(147,166,192,.6)'; ctx.lineWidth = 1.2; ctx.setLineDash([4, 3]);
      ctx.beginPath(); ctx.moveTo(mx, y - 14); ctx.lineTo(mx, y + 44); ctx.stroke(); ctx.setLineDash([]);
      ctx.direction = 'ltr';
      NET.text(ctx, 'MTU ' + underlayMtu, mx, y - 20, { size: 8.5, align: 'center', color: frag > 1 ? '#ef6472' : 'rgba(147,166,192,.85)', mono: true });
      NET.text(ctx, api.t('الحجم على الوصلة', 'on the wire') + ' ' + total + ' B', w / 2, y + 62,
        { size: 11, align: 'center', color: '#e8f0fa' });
      NET.text(ctx, frag > 1 ? api.t('أكبر من MTU → ' + frag + ' أجزاء', 'bigger than MTU → ' + frag + ' pieces')
        : api.t('بيدخل في حزمة واحدة', 'fits in one packet'),
        w / 2, h - 10, { size: 10.5, align: 'center', color: frag > 1 ? '#ef6472' : '#5bd97a' });

      mOver.set(String(over));
      mTotal.set(String(total));
      mFrag.set(String(frag));
      mEff.set(((payload / total) * 100).toFixed(1));
      fld.set([
        { k: 'VNI', v: api.t('24 بت', '24 bit') },
        { k: 'UDP', v: '4789' },
        { k: 'MTU', v: String(underlayMtu) },
        { k: api.t('أقصى حمولة', 'max payload'), v: String(underlayMtu - over) }
      ], api.t('التغليف', 'encapsulation'));
    }

    api.ui.slider(api.panel, { label: { ar: 'MTU للشبكة التحتية', en: 'Underlay MTU' }, min: 1280, max: 1600, step: 10, value: underlayMtu,
      format: function (v) { return v + ' B'; }, oninput: function (v) { underlayMtu = v; draw(); } });
    api.ui.slider(api.panel, { label: { ar: 'حمولة الإطار', en: 'Frame payload' }, min: 200, max: 1500, step: 20, value: payload,
      format: function (v) { return v + ' B'; }, oninput: function (v) { payload = v; draw(); } });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> كل تغليف بياخد من الحمولة. قبل ما تبني overlay، احسب الـMTU، وإلا هتلاقي حزم كبيرة بتتفكك والتطبيق بيشتكي.',
      '<b>Takeaway:</b> Every encapsulation layer takes from the payload. Work out the MTU before building an overlay, or large packets will fragment and the application will complain.'));
    st.setDraw(draw);
  }
});
LAB.define({
  id: 'capstone', num: 100, category: 'ops',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h4l2-5 3 10 2-5h7"/><circle cx="12" cy="12" r="10" opacity=".25"/></svg>',
  title: { ar: 'حزمة واحدة من أولها لآخرها', en: 'One packet, end to end' },
  subtitle: { ar: 'كل الطبقات في رحلة واحدة', en: 'Every layer in a single journey' },
  card: { ar: 'حزمة واحدة بتلمس كل حاجة اتعلمتها: MAC، ARP، IP، TCP، DNS، TLS، وFirewall. جرّب تعطّل أي خطوة وشوف الرحلة بتتوقف فين.', en: 'One packet touches everything you learned: MAC, ARP, IP, TCP, DNS, TLS and a firewall. Break any step and watch where the journey stops.' },
  fact: {
    ar: 'الرحلة الكاملة لفتح https://example.com: (1) DNS query لـUDP/53 — ARP للبوابة الأول. (2) رد DNS بعنوان IP. (3) TCP handshake SYN / SYN-ACK / ACK — وكل حزمة بتتحط في إطار Ethernet بعنوان MAC للبوابة، والـTTL بيقل عند كل راوتر. (4) TLS handshake: ClientHello، شهادة، تحقق، مفاتيح. (5) طلب HTTP GET جوه TLS. (6) الرد. (7) FIN/FIN-ACK/ACK. أي خطوة تفشل، الأعراض بتقول لك الطبقة: DNS فشل = اسم مش بيتحول، TCP فشل = اتصال مرفوض، TLS فشل = شهادة أو وقت غلط. المهندس الشاطر بيقرأ الأعراض مش بيخمّن.',
    en: 'The full journey of opening https://example.com runs like this: a DNS query over UDP port 53, which first needs ARP for the gateway; the DNS answer with an IP address; a TCP handshake of SYN, SYN-ACK and ACK, with every packet placed in an Ethernet frame addressed to the gateway and the TTL decremented at each router; a TLS handshake of ClientHello, certificate, verification and keys; an HTTP GET inside TLS; the response; and a FIN, FIN-ACK and ACK teardown. When a step fails the symptom names the layer: a DNS failure means a name will not resolve, a refused TCP connection means nothing is listening, a TLS failure means a certificate or clock problem. A good engineer reads the symptom instead of guessing.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اقفل DNS وشوف الرسالة بتقول إيه، وبعدين اقفل TLS وشوف الفرق.',
    en: '<b>Try this:</b> break DNS and read the error, then break TLS and compare.'
  },
  schematic: true,
  source: { label: 'RFC 1035 (DNS), RFC 9293 (TCP), RFC 8446 (TLS 1.3), RFC 9110 (HTTP semantics), RFC 826 (ARP)', url: 'https://www.rfc-editor.org/rfc/rfc8446' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var steps = [
      { id: 'arp', ar: 'ARP للبوابة', en: 'ARP for gateway', l: 2 },
      { id: 'dns', ar: 'DNS استعلام', en: 'DNS query', l: 7 },
      { id: 'tcp', ar: 'TCP handshake', en: 'TCP handshake', l: 4 },
      { id: 'tls', ar: 'TLS شهادة ومفاتيح', en: 'TLS certificate and keys', l: 5 },
      { id: 'http', ar: 'HTTP GET', en: 'HTTP GET', l: 7 },
      { id: 'fin', ar: 'إغلاق الاتصال', en: 'Connection close', l: 4 }
    ];
    var broken = {};

    var mReached = api.metric({ label: { ar: 'آخر خطوة', en: 'Reached' }, unit: '' });
    var mLayer = api.metric({ label: { ar: 'الطبقة', en: 'Layer' }, unit: '' });
    var mTime = api.metric({ label: { ar: 'الزمن', en: 'Time' }, unit: 'ms' });
    var mState = api.metric({ label: { ar: 'النتيجة', en: 'Result' }, unit: '' });
    var fld = api.fields();

    function run() {
      var t = 0, out = [];
      for (var i = 0; i < steps.length; i++) {
        var s = steps[i];
        if (broken[s.id]) { out.push({ s: s, ok: false, t: t }); return { list: out, fail: s, t: t }; }
        t += [2, 22, 44, 96, 30, 12][i];
        out.push({ s: s, ok: true, t: t });
      }
      return { list: out, fail: null, t: t };
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      NET.bg(ctx, w, h);
      var r = run();
      var y0 = h * 0.12, lh = (h - y0 - 34) / steps.length;
      for (var i = 0; i < steps.length; i++) {
        var it = r.list[i]; if (!it) continue;
        var s = it.s, y = y0 + i * lh;
        var col = !it.ok ? '#ef6472' : 'rgba(91,217,122,.9)';
        ctx.strokeStyle = col; ctx.lineWidth = 1.2;
        ctx.fillStyle = it.ok ? 'rgba(20,34,52,.9)' : 'rgba(239,100,114,.14)';
        NET.rr(ctx, 28, y, w - 56, lh - 6, 4); ctx.fill(); ctx.stroke();
        ctx.fillStyle = col; ctx.beginPath(); ctx.arc(44, y + (lh - 6) / 2, 4, 0, 7); ctx.fill();
        NET.text(ctx, api.t(s.ar, s.en), 58, y + (lh - 6) / 2 + 4, { size: 10, color: it.ok ? '#e8f0fa' : '#ef6472' });
        ctx.direction = 'ltr';
        NET.text(ctx, 'L' + s.l, w - 92, y + (lh - 6) / 2 + 4, { size: 9, color: 'rgba(147,166,192,.85)', mono: true });
        NET.text(ctx, it.ok ? it.t + ' ms' : '✕', w - 40, y + (lh - 6) / 2 + 4, { size: 9, align: 'right', color: it.ok ? 'rgba(147,166,192,.9)' : '#ef6472', mono: true });
      }
      var msg = r.fail ? api.t('توقفت عند: ', 'stopped at: ') + api.t(r.fail.ar, r.fail.en)
        : api.t('الرحلة كاملة — الصفحة ظهرت', 'the whole journey — page loaded');
      NET.text(ctx, msg, w / 2, h - 8, { size: 10.5, align: 'center', color: r.fail ? '#ef6472' : '#5bd97a' });

      mReached.set(r.fail ? api.t(r.fail.ar, r.fail.en).split(' ')[0] : api.t('النهاية', 'end'));
      mLayer.set('L' + (r.fail ? r.fail.l : 7));
      mTime.set(String(r.t));
      mState.set(r.fail ? api.t('فشل', 'failed') : api.t('نجح', 'ok'));
      fld.set([
        { k: 'GET', v: '/ HTTP/2' },
        { k: 'TLS', v: '1.3' },
        { k: api.t('الشهادة', 'certificate'), v: broken.tls ? api.t('مرفوضة', 'rejected') : api.t('سليمة', 'valid') },
        { k: 'TTL', v: '64 → 57' }
      ], api.t('الطلب', 'the request'));
    }

    var labels = { ar: ['ARP', 'DNS', 'TCP', 'TLS', 'HTTP', 'إغلاق'], en: ['ARP', 'DNS', 'TCP', 'TLS', 'HTTP', 'Close'] };
    api.ui.segmented(api.panel, {
      label: { ar: 'اكسر خطوة', en: 'Break a step' },
      options: [{ value: '', label: api.t('سليم', 'none') }].concat(steps.map(function (s) {
        return { value: s.id, label: api.t(s.ar.split(' ')[0], s.en.split(' ')[0]) };
      })),
      value: '', onchange: function (v) { broken = {}; if (v) broken[v] = true; draw(); }
    });

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الشبكة مش طبقات منفصلة، هي رحلة واحدة. لما تعرف ترتيب الخطوات، العرض اللي قدامك بيقول لك الطبقة — ومش محتاج تخمّن.',
      '<b>Takeaway:</b> A network is not separate layers but one journey. Once you know the order of the steps, the symptom in front of you names the layer and you do not have to guess.'));
    st.setDraw(draw);
  }
});
