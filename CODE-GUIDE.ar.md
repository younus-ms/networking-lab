# دليل الكود — مختبر الشبكات

## الفكرة
المشروع 100 محطة، كل واحدة ملف مستقل، والبناء بيجمعهم في ملف HTML واحد يشتغل بدون إنترنت. مفيش framework، مفيش مكتبات — JavaScript عادي وcanvas.

## الملفات
```
template.html          القالب: فيه /*{{STYLES}}*/ و /*{{CORE}}*/ و /*{{STATIONS}}*/
styles.css             كل التنسيق
core.js                المحرك
station-NN-<name>.js   محطة واحدة لكل ملف
build.mjs              السكربت اللي بيجمع
Networking-Lab.html    الناتج النهائي (متعملّش تحرره بالإيد)
```

## المحرك (core.js)
- `LAB.define({...})` — بتسجّل محطة. كل ملف محطة بينده مرة واحدة.
- `LAB.i18n` — الترجمة: كل نص بيتكتب `api.t('عربي', 'English')`. اللغة الافتراضية عربي، بتتحفظ في `localStorage['nlab.lang']`، وتقدر تفرضها من اللينك بـ`?lang=en`.
- التوجيه: `#/s12` بيفتح المحطة 12، و`#/check` بيشغّل الفحص الذاتي.
- `api.stage({ratio})` — بيعمل canvas مع مراقب حجم. **لازم** تنهي كل محطة بـ`st.setDraw(draw)` — المراقب بيمسح الرسم عند تغيير الحجم، فلو رسمت مرة واحدة بس هتلاقي الشاشة فاضية بعد أول resize.
- `api.ui.*` — الضوابط: `slider`، `segmented`، `toggle`، `text`، `button`. كل واحد بياخد `label` بصيغة `{ar, en}` و`oninput`/`onchange`.
- `api.metric({label})` — بطاقة رقم كبيرة تحت الرسم، بتتحدث بـ`.set(value)`.
- `api.fields(rows, title)` — لوحة الحقول: مصفوفة `{k, v}` بتتعرض كجدول زي رأس الحزمة الحقيقي.
- `api.setTakeaway(html)` — الخلاصة في آخر المحطة.
- `api.anim(fn)` — حلقة رسم متحركة (بتتوقف لما المحطة تتقفل).
- `window.NET` — أدوات الرسم: `bg`، `grid`، `text`، `rr`، `link`، `dev`، `pkt`، `arrow`، `stack`، `strip`، `ip`، `mac`.

## عقد المحطة
```js
LAB.define({
  id: 'unique-slug', num: 42, category: 'tcp',
  icon: '<svg .../>',
  title:    { ar: '...', en: '...' },
  subtitle: { ar: '...', en: '...' },
  card:     { ar: '...', en: '...' },   // وصف قصير في الكارت
  fact:     { ar: '...', en: '...' },   // الشرح الطويل
  tryThis:  { ar: '...', en: '...' },   // اقتراح تجربة
  source:   { label: 'RFC ...', url: '...' },
  init: function (api) {
    var st = api.stage({ ratio: 0.44 });
    function draw() { /* الرسم */ }
    api.ui.slider(api.panel, {...});
    api.setTakeaway(api.t('...', '...'));
    st.setDraw(draw);        // إلزامي
  }
});
```

## إضافة محطة جديدة
1. اعمل `station-101-<name>.js` بنفس العقد.
2. ضيفه في قائمة الملفات في `build.mjs` (أو خليه يلقطها تلقائيًا لو النمط مطابق).
3. `node build.mjs`.
4. افتح `Networking-Lab.html#/check` — لازم `fails=0`.

## قواعد الرسم
- النصوص الرقمية أو اللاتينية ارسمها بـ`ctx.direction = 'ltr'` — الـcanvas بيورث اتجاه الصفحة، والأرقام في سياق عربي بتتقلب.
- متجمعش رقم قبل نص عربي في نفس السلسلة؛ استخدم القوسين أو خزّن الرقم في `sub`.
- الرسم لازم يكون مقروء عند 360px عرض كمان (الموبايل).
- في وضع headless بيتوقف `requestAnimationFrame`، فابدأ كل محطة بحالة معنى بها مشهد ساكن.

## الترجمة
كل نص ظاهر لازم يكون له نسختين. مفيش نص عربي مدفون في الـHTML. لو ضفت مصطلح جديد، ضيفه في الاتنين عشان الفحص مايفشلش.
