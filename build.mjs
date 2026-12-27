// سكربت البناء: يقرأ القالب + الأنماط + المحرّك + كل ملفات المحطات
// ويدمجها في ملف HTML واحد مستقل تمامًا. لا مكتبات، لا شبكة، لا خطوات معقدة:
//   node build.mjs  →  Networking-Lab.html
// السبب: التطبيق لازم يفتح بالدبل كليك من فلاشة، بدون سيرفر وبدون إنترنت.
import fs from 'node:fs';
import path from 'node:path';
const root = path.dirname(new URL(import.meta.url).pathname);
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

// المحطات: كل ملف بالشكل station-NN-*.js محطة واحدة، والترتيب أبجدي
// حتى تبقى الأرقام (01..100) متسلسلة كما تظهر في شريط المحطات.
const stationFiles = fs.readdirSync(root)
  .filter(f => /^station-\d+.*\.js$/.test(f))
  .sort((a, b) => parseInt(a.match(/\d+/)[0], 10) - parseInt(b.match(/\d+/)[0], 10));

const stations = stationFiles.map(f => `/* ---- ${f} ---- */\n` + read(f)).join('\n\n');

// الدمج: استبدال العناصر النائبة الثلاثة داخل القالب بمحتوى CSS وJS.
// استخدام دالة بدل نص الاستبدال يمنع تفسير رموز مثل $& داخل الكود.
let html = read('template.html');
html = html.replace('/*{{STYLES}}*/', () => read('styles.css'))
           .replace('/*{{CORE}}*/', () => read('core.js'))
           .replace('/*{{STATIONS}}*/', () => stations);

// الكتابة: ملف واحد نهائي بجانب المصادر، وهو نفس الملف الذي يُرفع على Drive.
fs.writeFileSync(path.join(root, 'Networking-Lab.html'), html);
console.log('stations:', stationFiles.length, '| built:', (Buffer.byteLength(html) / 1024).toFixed(1) + ' KB');
