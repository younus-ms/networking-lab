# مختبر الشبكات — Networking Lab

**100 محطة تفاعلية في ملف HTML واحد، يشتغل بدون إنترنت.**
**100 interactive stations in one offline HTML file.**

الملف: `Networking-Lab.html` — افتحه في أي متصفح. لا سيرفر، لا إنترنت، لا تثبيت.

---

## عربي

### إيه ده؟
مختبر شبكات كامل، 100 محطة، كل محطة فيها:
- **محاكاة تفاعلية** تقودها بنفسك: ابعت حزمة، اقطع وصلة، غيّر قناع، شوف مصافحة.
- **لوحة حقول حية** بتعرض الحقول الحقيقية في الطبقة اللي بتدرسها: الإطار، MAC، رأس IP مع TTL، المنافذ، الأعلام، أرقام التسلسل.
- **خلاصة في سطر** في آخر كل محطة.

### إزاي تستخدمه
1. افتح `Networking-Lab.html`.
2. اختار المحطة من الشريط العلوي أو من الصفحة الرئيسية.
3. بدّل اللغة من زر `EN / عربي` — الاختيار بيتحفظ في المتصفح، وأي محطة تقدر تفتحها مباشرة بلينك زي `Networking-Lab.html#/s42`.
4. زر **رسم توضيحي** يبسّط الرسم، وزر **تشغيل وإصلاح** يفتح المحاكاة خطوة بخطوة.

### المحطات (100)
| المجموعة | المحطات |
|---|---|
| أساسيات وOSI | 1-10 |
| Ethernet وMAC | 11-18 |
| ARP وIP | 19-28 |
| التقسيم الفرعي والتوجيه | 29-40 |
| TCP وUDP | 41-52 |
| DNS وDHCP وHTTP وTLS | 53-66 |
| Wi-Fi وVLAN وNAT | 67-78 |
| الجودة والتشغيل | 79-100 |

القائمة الكاملة بالأسماء في `SOURCES.md`، وكل محطة جنبها المصدر اللي أرقامها وسلوكها جايين منه.

### المصادر
كل رقم في المختبر (حجم رأس، مهلة، عدد بتات، ترتيب رسائل) مبني على RFC أو معيار IEEE أو مرجع، ومكتوب في `SOURCES.md` مع التبسيط اللي اتعمل للتعليم.

### الكود
- `template.html` — القالب، فيه 3 أماكن للحقن.
- `styles.css` — التنسيق.
- `core.js` — المحرك: التسجيل، الترجمة، التوجيه، الضوابط، لوحة الحقول، أدوات الرسم.
- `stations.js` — المئة محطة، كل واحدة `LAB.define({...})` مستقلة والتعليقات بالعربي. (النسخة المضغوطة في Drive فيها كل محطة في ملف منفصل `station-NN-*.js`.)
- `build.mjs` — بيجمع كل حاجة في ملف HTML واحد.

شرح الكود بالتفصيل: `CODE-GUIDE.ar.md` و `CODE-GUIDE.en.md`.

### البناء
```bash
node build.mjs
```
بيطلع `Networking-Lab.html` جاهز. الفحص الذاتي: افتح `Networking-Lab.html#/check` — لازم يقول `CHECK total=100 fails=0`.

![لقطة من المحطة 100](screenshot.png)

---

## English

### What it is
A complete networking lab: 100 stations, each with an interactive simulation you drive yourself (send a packet, break a link, change a mask, watch a handshake), a live field panel showing the real fields at that layer (frame, MAC, IP header with TTL, ports, flags, sequence numbers), and a one-line takeaway.

### Using it
1. Open `Networking-Lab.html` in any browser.
2. Pick a station from the top strip or the index page.
3. Switch language with the `EN / عربي` button. The choice is remembered in the browser, and any station has a direct link such as `Networking-Lab.html#/s42`.
4. The **schematic** button simplifies the drawing; the **run and repair** button steps the simulation.

### Stations
The full list with names and sources is in `SOURCES.md`. Groups: OSI and fundamentals (1-10), Ethernet and MAC (11-18), ARP and IP (19-28), subnetting and routing (29-40), TCP and UDP (41-52), DNS, DHCP, HTTP and TLS (53-66), Wi-Fi, VLANs and NAT (67-78), QoS and operations (79-100).

### Sources
Every number in the lab (header size, timer, bit count, message order) comes from an RFC, an IEEE standard or a reference, recorded in `SOURCES.md` with the simplification made for teaching.

### Code
`template.html` (three injection points), `styles.css`, `core.js` (registry, i18n, routing, controls, field panel, drawing kit), `stations.js` (the 100 stations, each a self-contained `LAB.define({...})`, commented in Arabic; the zip in Drive keeps one file per station), `build.mjs` (bundles everything into one HTML file). Details in `CODE-GUIDE.en.md`.

### Build
```bash
node build.mjs
```
Self-test: open `Networking-Lab.html#/check`, which must print `CHECK total=100 fails=0`.

---

## التشغيل على لينكس · Running on Linux

```bash
./run.sh        # يقدّم الملف على http://localhost:8000 ويطبع الرابط
```
أو افتح `Networking-Lab.html` بالنقر المزدوج: نفس الملف يعمل بدون سيرفر وبدون إنترنت.
الخطوات على ويندوز فوق زي ما هي؛ لينكس محتاج بس `python3` (موجود في أي توزيعة).

![تشغيل المعمل على لينكس · the lab running on Linux](screenshot-linux.png)

### ما تم التحقق منه · What was verified

- بُني الملف واتفتح في Chrome (headless) على لينكس في ٢٧ ديسمبر ٢٠٢٦: الصفحة اترسمت، ومفيش أخطاء JavaScript في الـ console.
- `run.sh` اتجرّب على لينكس وقدّم الصفحة برد 200.
- الصورة أعلاه لقطة من التشغيل الفعلي، مش رسم توضيحي.
- لم يُجرَّب على ويندوز في الجولة دي؛ خطوات ويندوز فوق متوثّقة من قبل.

Verified on Linux on 27 December 2026: the file was built and opened in headless Chrome with no JavaScript
console errors, `run.sh` served the page over HTTP (200), and the screenshot above comes from that run. It was
not re-tested on Windows in this pass; the Windows steps above are the earlier documented ones.
