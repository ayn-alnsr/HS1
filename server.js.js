const express = require('express');
const https = require('https');
const http = require('http');
const tls = require('tls');
const dns = require('dns').promises;
const path = require('path');
const crypto = require('crypto');
const url = require('url');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// تخزين حالة الفحص
const scans = new Map();

// ==================== أدوات مساعدة ====================

function validateURL(input) {
    try {
        const parsed = new URL(input);
        if (!['http:', 'https:'].includes(parsed.protocol)) return null;
        const host = parsed.hostname;
        // منع فحص localhost والشبكات الداخلية
        if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null;
        if (host.startsWith('192.168.') || host.startsWith('10.') || host.startsWith('172.')) return null;
        return parsed;
    } catch { return null; }
}

function makeRequest(targetUrl, options = {}) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(targetUrl);
        const mod = parsed.protocol === 'https:' ? https : http;
        const reqOptions = {
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: options.method || 'GET',
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                ...options.headers
            },
            timeout: options.timeout || 10000,
            rejectUnauthorized: false
        };

        const req = mod.request(reqOptions, (res) => {
            // تتبع التحويلات
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && options.followRedirects !== false) {
                let redirectUrl = res.headers.location;
                if (redirectUrl.startsWith('/')) {
                    redirectUrl = parsed.protocol + '//' + parsed.host + redirectUrl;
                }
                makeRequest(redirectUrl, { ...options, followRedirects: (options.followRedirectsCount || 0) + 1 })
                    .then(resolve)
                    .catch(reject);
                res.resume();
                return;
            }
            if ((options.followRedirectsCount || 0) > 5) {
                res.resume();
                reject(new Error('Too many redirects'));
                return;
            }

            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                let tlsInfo = null;
                try {
                    if (res.socket && res.socket.getProtocol) {
                        tlsInfo = {
                            protocol: res.socket.getProtocol(),
                            cipher: res.socket.getCipher ? res.socket.getCipher() : null,
                            authorized: res.socket.authorized,
                            authorizationError: res.socket.authorizationError
                        };
                    }
                } catch (e) {}
                resolve({ statusCode: res.statusCode, headers: res.headers, body: data, tlsInfo });
            });
        });

        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
        req.end();
    });
}

function updateProgress(scanId, checkName, progress, findings) {
    const scan = scans.get(scanId);
    if (!scan) return;
    scan.progress = progress;
    scan.currentCheck = checkName;
    if (findings && findings.length > 0) {
        scan.findings.push(...findings);
    }
    scan.completedChecks.push(checkName);
}

// ==================== فحوصات الأمان ====================

// 1. فحص رؤوس الأمان
async function checkSecurityHeaders(headers) {
    const findings = [];
    const securityHeaders = [
        { name: 'Content-Security-Policy', label: 'سياسة أمن المحتوى (CSP)', sev: 65, level: 'Medium', desc: 'الموقع لا ي implementa سياسة أمن المحتوى (CSP). بدون CSP، لا توجد قيود على مصادر تحميل السكريبتات والصور، مما يزيد بشكل كبير من خطر هجمات XSS وحقن البيانات.', rec: 'قم بتطبيق رأس Content-Security-Policy. ابدأ بوضع التقرير فقط (Content-Security-Policy-Report-Only) للاختبار، ثم فرضه. استخدم: default-src \'self\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\';' },
        { name: 'X-Content-Type-Options', label: 'منع تتبع نوع المحتوى', sev: 35, level: 'Low', desc: 'رأس X-Content-Type-Options غير موجود، مما يسمح للمتصفحات بتخمين نوع المحتوى (MIME-sniffing). قد يؤدي هذا لتفسير ملف بطريقة مختلفة عن المقصودة وتنفيذ محتوى خبيث.', rec: 'أضف X-Content-Type-Options: nosniff لجميع الاستجابات.' },
        { name: 'Referrer-Policy', label: 'سياسة المرجع', sev: 30, level: 'Low', desc: 'رأس Referrer-Policy غير موجود، مما يعني أن المتصفح سيرسل عناوين URL كاملة كمرجع لمواقع أخرى، مما قد يكشف معلمات حساسة ومسارات داخلية.', rec: 'أضف Referrer-Policy: strict-origin-when-cross-origin لتقييد معلومات المرجع.' },
        { name: 'Permissions-Policy', label: 'سياسة الصلاحيات', sev: 40, level: 'Low', desc: 'رأس Permissions-Policy غير موجود، مما يسمح لجميع ميزات المتصفح (الكاميرا، الميكروفون، الموقع الجغرافي) بالعمل بشكل افتراضي.', rec: 'قم بتطبيق رأس Permissions-Policy المقيد. مثال: Permissions-Policy: camera=(), microphone=(), geolocation=().' },
        { name: 'X-XSS-Protection', label: 'حماية XSS', sev: 20, level: 'Low', desc: 'رأس X-XSS-Protection غير موجود. رغم أن هذا الرأس قديم، إلا أن وجوده يوفر حماية إضافية في المتصفحات القديمة.', rec: 'أضف X-XSS-Protection: 1; mode=block كطبقة حماية إضافية.' },
    ];

    for (const sh of securityHeaders) {
        const found = Object.keys(headers).some(k => k.toLowerCase() === sh.name.toLowerCase());
        if (!found) {
            findings.push({
                name: `رأس أمان مفقود: ${sh.label}`,
                severity: sh.sev, level: sh.level,
                desc: sh.desc, rec: sh.rec, cat: 'رؤوس الأمان'
            });
        }
    }
    return findings;
}

// 2. فحص SSL/TLS
async function checkTLS(parsedUrl) {
    const findings = [];
    const hostname = parsedUrl.hostname;

    return new Promise((resolve) => {
        const socket = tls.connect(443, hostname, { servername: hostname, rejectUnauthorized: false }, () => {
            const protocol = socket.getProtocol();
            const cipher = socket.getCipher();

            // فحص إصدار البروتوكول
            if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
                findings.push({
                    name: 'إصدار TLS ضعيف',
                    severity: 85, level: 'Critical',
                    desc: `الخادم يدعم إصدار ${protocol} القديم. هذا الإصدار يحتوي على ثغرات أمنية معروفة تسمح بهجمات تخفيض المستوى.`,
                    rec: 'عطل دعم TLS 1.0 و 1.1. اضبط الخادم لقبول TLS 1.2+ فقط مع مجموعات تشفير قوية.',
                    cat: 'SSL/TLS'
                });
            } else if (protocol && protocol.startsWith('TLSv1.')) {
                findings.push({
                    name: 'يُفضل التحديث إلى TLS 1.3',
                    severity: 25, level: 'Low',
                    desc: `الخادم يستخدم ${protocol}. يُفضل التحديث إلى TLS 1.3 لأمان أعلى وأداء أفضل.`,
                    rec: 'قم بتفعيل TLS 1.3 على الخادم مع الاحتفاظ بدعم TLS 1.2 للتوافق.',
                    cat: 'SSL/TLS'
                });
            }

            // فحص قوة التشفير
            if (cipher) {
                const weakCiphers = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'anon'];
                const cipherName = cipher.name || '';
                if (weakCiphers.some(w => cipherName.toUpperCase().includes(w))) {
                    findings.push({
                        name: 'مجموعة تشفير ضعيفة',
                        severity: 88, level: 'Critical',
                        desc: `تم استخدام مجموعة تشفير ضعيفة: ${cipherName}. هذه المجموعة عرضة للاختراق.`,
                        rec: 'أزل مجموعات التشفير الضعيفة (RC4, DES, 3DES, EXPORT) من إعدادات الخادم واستخدم مجموعات ECDHE-AESGCM فقط.',
                        cat: 'SSL/TLS'
                    });
                }
            }

            // فحص صلاحية الشهادة
            const cert = socket.getPeerCertificate();
            if (cert) {
                const now = new Date();
                const expiry = new Date(cert.valid_to);
                const daysLeft = Math.floor((expiry - now) / (1000 * 60 * 60 * 24));

                if (daysLeft < 0) {
                    findings.push({
                        name: 'شهادة SSL منتهية الصلاحية',
                        severity: 95, level: 'Critical',
                        desc: `شهادة SSL منتهية منذ ${Math.abs(daysLeft)} يوم. المتصفحات ستعرض تحذيرات أمنية خطيرة.`,
                        rec: 'قم بتجديد شهادة SSL فوراً. استخدم Let\'s Encrypt للحصول على شهادة مجانية.',
                        cat: 'SSL/TLS'
                    });
                } else if (daysLeft < 30) {
                    findings.push({
                        name: 'شهادة SSL قاربت على الانتهاء',
                        severity: 55, level: 'Medium',
                        desc: `شهادة SSL ستنتهي خلال ${daysLeft} يوم.`,
                        rec: 'قم بتجديد الشهادة قبل انتهائها. فعّل التجديد التلقائي إذا كنت تستخدم Let\'s Encrypt.',
                        cat: 'SSL/TLS'
                    });
                }

                if (!socket.authorized) {
                    findings.push({
                        name: 'شهادة SSL غير موثوقة',
                        severity: 75, level: 'High',
                        desc: `شهادة SSL غير موثوقة: ${socket.authorizationError || 'خطأ غير معروف'}. قد يكون هذا بسبب شهادة موقعة ذاتياً أو سلسلة شهادات ناقصة.`,
                        rec: 'استخدم شهادة SSL صادرة من جهة موثوقة (CA). تأكد من تثبيت سلسلة الشهادات الكاملة.',
                        cat: 'SSL/TLS'
                    });
                }
            }

            socket.destroy();
            resolve(findings);
        });

        socket.on('error', () => {
            if (parsedUrl.protocol === 'http:') {
                // الموقع لا يدعم HTTPS
                findings.push({
                    name: 'لا يدعم HTTPS',
                    severity: 90, level: 'Critical',
                    desc: 'الموقع لا يدعم اتصالات HTTPS المشفرة. جميع البيانات تُرسل بنص عادي.',
                    rec: 'قم بتثبيت شهادة SSL وتفعيل HTTPS. استخدم Let\'s Encrypt للحصول على شهادة مجانية وأعد توجيه جميع طلبات HTTP إلى HTTPS.',
                    cat: 'SSL/TLS'
                });
            }
            resolve(findings);
        });

        socket.setTimeout(8000, () => {
            socket.destroy();
            resolve(findings);
        });
    });
}

// 3. فحص أمان ملفات تعريف الارتباط
async function checkCookies(headers) {
    const findings = [];
    const setCookie = headers['set-cookie'];
    if (!setCookie) {
        findings.push({
            name: 'لا توجد ملفات تعريف ارتباط لفحصها',
            severity: 0, level: 'Low',
            desc: 'لم يتم العثور على ملفات تعريف ارتباط في الاستجابة. هذا قد يكون طبيعياً إذا لم يكن الموقع يستخدم جلسات.',
            rec: 'تأكد من أن الموقع لا يحتاج لملفات تعريف ارتباط للمصادقة.',
            cat: 'أمان ملفات تعريف الارتباط'
        });
        return findings;
    }

    const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
    let missingHttpOnly = 0, missingSecure = 0, missingSameSite = 0;

    cookies.forEach(cookie => {
        if (!cookie.toLowerCase().includes('httponly')) missingHttpOnly++;
        if (!cookie.toLowerCase().includes('secure')) missingSecure++;
        if (!cookie.toLowerCase().includes('samesite')) missingSameSite++;
    });

    if (missingHttpOnly > 0) {
        findings.push({
            name: 'ملفات تعريف ارتباط بدون علامة HttpOnly',
            severity: 55, level: 'Medium',
            desc: `${missingHttpOnly} من ${cookies.length} ملفات تعريف الارتباط تفتقر لعلامة HttpOnly، مما يجعلها متاحة لجافاسكريبت وعرضة للسرقة عبر هجمات XSS.`,
            rec: 'فعّل علامة HttpOnly على جميع ملفات تعريف ارتباط الجلسات.',
            cat: 'أمان ملفات تعريف الارتباط'
        });
    }
    if (missingSecure > 0) {
        findings.push({
            name: 'ملفات تعريف ارتباط بدون علامة Secure',
            severity: 60, level: 'Medium',
            desc: `${missingSecure} من ${cookies.length} ملفات تعريف الارتباط تُرسل عبر اتصالات غير مشفرة، مما يعرض بيانات الجلسة للتنصت.`,
            rec: 'فعّل علامة Secure على جميع ملفات تعريف الارتباط لضمان إرسالها فقط عبر HTTPS.',
            cat: 'أمان ملفات تعريف الارتباط'
        });
    }
    if (missingSameSite > 0) {
        findings.push({
            name: 'ملفات تعريف ارتباط بدون علامة SameSite',
            severity: 50, level: 'Medium',
            desc: `${missingSameSite} من ${cookies.length} ملفات تعريف الارتباط تفتقر لعلامة SameSite، مما يجعلها عرضة لهجمات تزوير الطلبات (CSRF).`,
            rec: 'عيّن SameSite=Lax أو SameSite=Strict على جميع ملفات تعريف الارتباط.',
            cat: 'أمان ملفات تعريف الارتباط'
        });
    }

    return findings;
}

// 4. فحص CORS
async function checkCORS(headers) {
    const findings = [];
    const acao = headers['access-control-allow-origin'];

    if (acao === '*') {
        findings.push({
            name: 'سياسة CORS مفتوحة جداً',
            severity: 80, level: 'Critical',
            desc: 'رأس Access-Control-Allow-Origin مضبوط على wildcard (*)، مما يسمح لأي موقع بإجراء طلبات cross-origin إلى API الخاص بك.',
            rec: 'قيّد CORS لمواقع محددة موثوقة. لا تستخدم wildcard (*) مع بيانات الاعتماد. نفّذ قائمة بيضاء للأصول المسموحة.',
            cat: 'تكوين CORS'
        });
    } else if (acao) {
        // فحص ما إذا كان يعكس Origin بدون تحقق
        const acac = headers['access-control-allow-credentials'];
        if (acac === 'true') {
            findings.push({
                name: 'CORS مع بيانات اعتماد من أصل ديناميكي',
                severity: 72, level: 'High',
                desc: 'يبدو أن الخادم يعكس رأس Origin مع تفعيل بيانات الاعتماد، مما قد يسمح لأي موقع بالوصول للبيانات.',
                rec: 'تحقق من أن الأصول المسموحة يتم التحقق منها ضد قائمة بيضاء وليس مجرد انعكاس لرأس Origin.',
                cat: 'تكوين CORS'
            });
        }
    }
    return findings;
}

// 5. فحص الحماية من اختراق النقر
async function checkClickjacking(headers) {
    const findings = [];
    const xfo = Object.keys(headers).find(k => k.toLowerCase() === 'x-frame-options');
    const csp = headers['content-security-policy'] || '';

    if (!xfo && !csp.includes('frame-ancestors')) {
        findings.push({
            name: 'حماية مفقودة من اختراق النقر (Clickjacking)',
            severity: 70, level: 'High',
            desc: 'رأس X-Frame-Options غير موجود ولا يوجد توجيه frame-ancestors في CSP. الموقع عرضة لهجمات اختراق النقر حيث يمكن لمواقع خبيثة تضمين صفحاتك في إطارات غير مرئية.',
            rec: 'اضبط X-Frame-Options على DENY أو SAMEORIGIN. أضف أيضاً توجيه frame-ancestors في CSP لدعم المتصفحات الحديثة.',
            cat: 'حماية من اختراق النقر'
        });
    } else if (xfo) {
        const val = headers[xfo].toUpperCase();
        if (val === 'ALLOWALL') {
            findings.push({
                name: 'حماية اختراق النقر معطلة',
                severity: 82, level: 'Critical',
                desc: 'رأس X-Frame-Options مضبوط على ALLOWALL، مما يسمح لأي موقع بتضمين صفحاتك.',
                rec: 'غيّر القيمة إلى DENY أو SAMEORIGIN فوراً.',
                cat: 'حماية من اختراق النقر'
            });
        }
    }
    return findings;
}

// 6. فحص HSTS
async function checkHSTS(headers) {
    const findings = [];
    const hsts = Object.keys(headers).find(k => k.toLowerCase() === 'strict-transport-security');

    if (!hsts) {
        findings.push({
            name: 'رأس HSTS مفقود',
            severity: 55, level: 'Medium',
            desc: 'رأس Strict-Transport-Security غير موجود. بدون HSTS، قد يحاول المتصفح الاتصال عبر HTTP قبل التحويل إلى HTTPS، مما يعرض المستخدمين لهجمات تخفيض المستوى.',
            rec: 'أضف Strict-Transport-Security: max-age=31536000; includeSubDomains; preload لجميع الاستجابات. فكر في إضافة نطاقك لقائمة HSTS preload.',
            cat: 'HSTS'
        });
    } else {
        const val = headers[hsts];
        const maxAge = val.match(/max-age=(\d+)/);
        if (maxAge && parseInt(maxAge[1]) < 2592000) {
            findings.push({
                name: 'عمر HSTS قصير',
                severity: 35, level: 'Low',
                desc: `عمر max-age هو ${maxAge[1]} ثانية (أقل من 30 يوم). يُفضل قيمة أطول لحماية أفضل.`,
                rec: 'زيادة max-age إلى 31536000 (سنة واحدة) على الأقل.',
                cat: 'HSTS'
            });
        }
    }
    return findings;
}

// 7. فحص عرض الدليل
async function checkDirectoryListing(body, statusCode) {
    const findings = [];
    const indicators = [
        'Index of /', 'Directory listing for', '<title>Index of',
        'Parent Directory</a>', 'Last modified</th>', 'Size</th>'
    ];
    const bodyLower = (body || '').toLowerCase();
    const matchCount = indicators.filter(i => bodyLower.includes(i.toLowerCase())).length;

    if (matchCount >= 2 && statusCode === 200) {
        findings.push({
            name: 'عرض الدليل مفعّل',
            severity: 75, level: 'High',
            desc: 'عرض الدليل (Directory Listing) مفعّل على مسار واحد أو أكثر، مما يكشف هيكل الملفات وقد يعرض ملفات حساسة (ملفات تكوين، نسخ احتياطية، كود مصدري).',
            rec: 'عطّل عرض الدليل في إعدادات خادم الويب. في Apache: أزل "Indexes" من توجيه Options. في nginx: تأكد أن autoindex معطّل.',
            cat: 'عرض الدليل'
        });
    }
    return findings;
}

// 8. فحص الملفات المكشوفة
async function checkExposedFiles(baseUrl) {
    const findings = [];
    const paths = [
        { path: '/.git/HEAD', sev: 92, level: 'Critical', label: '.git' },
        { path: '/.env', sev: 95, level: 'Critical', label: '.env' },
        { path: '/.htaccess', sev: 88, level: 'Critical', label: '.htaccess' },
        { path: '/backup.sql', sev: 85, level: 'Critical', label: 'backup.sql' },
        { path: '/config.php', sev: 82, level: 'Critical', label: 'config.php' },
        { path: '/phpinfo.php', sev: 78, level: 'High', label: 'phpinfo.php' },
        { path: '/wp-config.php.bak', sev: 90, level: 'Critical', label: 'wp-config.php.bak' },
        { path: '/debug.log', sev: 70, level: 'High', label: 'debug.log' },
        { path: '/.svn/entries', sev: 85, level: 'Critical', label: '.svn' },
        { path: '/web.config', sev: 80, level: 'High', label: 'web.config' },
    ];

    const checks = paths.map(async ({ path: p, sev, level, label }) => {
        try {
            const res = await makeRequest(baseUrl + p, { method: 'HEAD', timeout: 5000, followRedirects: false });
            if (res.statusCode === 200) {
                findings.push({
                    name: `ملف حساس مكشوف: ${label}`,
                    severity: sev, level: level,
                    desc: `تم العثور على ${label} متاحاً للوصول العام. هذا الملف قد يحتوي على معلومات حساسة مثل كلمات المرور، مفاتيح API، أو كود مصدري.`,
                    rec: `قم بحظر الوصول إلى ${label} عبر إعدادات خادم الويب. أضف قواعد لمنع الوصول المباشر للملفات الحساسة.`,
                    cat: 'كشف الملفات المكشوفة'
                });
            }
        } catch (e) {}
    });

    await Promise.all(checks);
    return findings;
}

// 9. فحص كشف معلومات الخادم
async function checkServerDisclosure(headers) {
    const findings = [];
    const server = headers['server'];
    const xPoweredBy = headers['x-powered-by'];
    const via = headers['via'];

    if (server && server.length > 5) {
        const versionMatch = server.match(/[\d]+\.[\d]+/);
        if (versionMatch) {
            findings.push({
                name: 'كشف إصدار خادم الويب',
                severity: 42, level: 'Low',
                desc: `رأس Server يكشف معلومات مفصلة: "${server}". معرفة الإصدار الدقيق تساعد المهاجمين في استغلال ثغرات محددة.`,
                rec: 'في Apache: اضبط ServerTokens Prod. في nginx: أضف server_tokens off. أزل أي رأس X-Powered-By.',
                cat: 'كشف معلومات الخادم'
            });
        } else {
            findings.push({
                name: 'كشف نوع خادم الويب',
                severity: 25, level: 'Low',
                desc: `رأس Server يكشف نوع الخادم: "${server}".`,
                rec: 'أخفِ نوع الخادم في إعداداته.',
                cat: 'كشف معلومات الخادم'
            });
        }
    }

    if (xPoweredBy) {
        findings.push({
            name: 'كشف تقنية الخادم عبر X-Powered-By',
            severity: 38, level: 'Low',
            desc: `رأس X-Powered-By يكشف: "${xPoweredBy}". هذا يكشف التقنية المستخدمة للمهاجمين.`,
            rec: 'أزل رأس X-Powered-By. في PHP: اضبط expose_php = Off في php.ini. في Express: app.disable(\'x-powered-by\').',
            cat: 'كشف معلومات الخادم'
        });
    }

    if (via) {
        findings.push({
            name: 'كشف معلومات الوكيل العكسي',
            severity: 30, level: 'Low',
            desc: `رأس Via يكشف: "${via}". هذا قد يكشف بنية الشبكة الداخلية.`,
            rec: 'أخفِ رأس Via في إعدادات الوكيل العكسي.',
            cat: 'كشف معلومات الخادم'
        });
    }

    return findings;
}

// 10. اكتشاف التقنيات
async function detectTechnology(headers, body) {
    const findings = [];
    const techs = [];

    const server = (headers['server'] || '').toLowerCase();
    const xpb = (headers['x-powered-by'] || '').toLowerCase();
    const bodyLower = (body || '').toLowerCase();

    if (server.includes('apache')) techs.push('Apache');
    if (server.includes('nginx')) techs.push('Nginx');
    if (server.includes('iis')) techs.push('IIS');
    if (server.includes('cloudflare')) techs.push('Cloudflare');
    if (xpb.includes('php')) techs.push('PHP');
    if (xpb.includes('express')) techs.push('Express.js');
    if (xpb.includes('asp.net')) techs.push('ASP.NET');
    if (bodyLower.includes('wp-content') || bodyLower.includes('wordpress')) techs.push('WordPress');
    if (bodyLower.includes('react') || bodyLower.includes('__next')) techs.push('React/Next.js');
    if (bodyLower.includes('vue') || bodyLower.includes('vuetify')) techs.push('Vue.js');
    if (bodyLower.includes('angular')) techs.push('Angular');
    if (bodyLower.includes('jquery')) techs.push('jQuery');
    if (bodyLower.includes('bootstrap')) techs.push('Bootstrap');
    if (bodyLower.includes('laravel')) techs.push('Laravel');
    if (bodyLower.includes('django')) techs.push('Django');

    if (techs.length > 0) {
        findings.push({
            name: 'تقنيات مكتشفة: ' + techs.join(', '),
            severity: 0, level: 'Low',
            desc: `تم اكتشاف التقنيات التالية: ${techs.join(', ')}. معرفة التقنيات المستخدمة يساعد المهاجمين في استهداف ثغرات محددة.`,
            rec: 'لا يوجد إجراء مباشر، لكن كن واعياً بأن المهاجمين يمكنهم تحديد تقنياتك. تأكد من تحديث جميع التقنيات لأحدث إصداراتها.',
            cat: 'اكتشاف التقنيات'
        });
    }
    return findings;
}

// 11. فحص أمان DNS
async function checkDNS(hostname) {
    const findings = [];
    try {
        const addresses = await dns.resolve4(hostname);
        if (addresses.length > 0) {
            findings.push({
                name: `سجلات DNS: ${addresses.join(', ')}`,
                severity: 0, level: 'Low',
                desc: `عنوان IP للخادم: ${addresses.join(', ')}.`,
                rec: 'تأكد من أن عناوين IP لا تنتمي لشبكات خاصة وأن خوادم DNS تستخدم DNSSEC.',
                cat: 'أمان DNS'
            });
        }
    } catch (e) {
        findings.push({
            name: 'فشل حل DNS',
            severity: 45, level: 'Medium',
            desc: 'فشل حل سجلات DNS للنطاق. قد يشير هذا إلى مشكلة في إعدادات DNS.',
            rec: 'تحقق من إعدادات DNS للنطاق وتأكد من صحة سجلات A و AAAA.',
            cat: 'أمان DNS'
        });
    }
    return findings;
}

// 12. فحص مؤشرات المصادقة
async function checkAuthIndicators(headers, body) {
    const findings = [];
    const bodyLower = (body || '').toLowerCase();

    // فحص وجود نماذج تسجيل دخول
    const hasLoginForm = bodyLower.includes('type="password"') || bodyLower.includes('type=\'password\'');

    if (hasLoginForm) {
        // فحص ما إذا كان النموذج يستخدم HTTPS
        const hasSecureForm = bodyLower.includes('action="https://') || bodyLower.includes('action=\'https://');
        if (!hasSecureForm && !bodyLower.includes('action=') && url_parse) {
            // قد يكون النموذج يُرسل لنفس الصفحة
        }

        // فحص CSRF token
        const hasCSRF = bodyLower.includes('csrf') || bodyLower.includes('_token') || bodyLower.includes('antiforgery');
        if (!hasCSRF) {
            findings.push({
                name: 'نموذج تسجيل دخول بدون حماية CSRF',
                severity: 68, level: 'High',
                desc: 'تم اكتشاف نموذج تسجيل دخول لا يحتوي على رمز CSRF. هذا يجعل النموذج عرضة لهجمات تزوير الطلبات.',
                rec: 'أضف رمز CSRF token لكل نموذج. في Laravel استخدم @csrf، في Django استخدم {% csrf_token %}، في Express استخدم حزمة csurf.',
                cat: 'أمان المصادقة'
            });
        }

        // فحص تحديد المعدل
        findings.push({
            name: 'يُنصح بتقييد محاولات تسجيل الدخول',
            severity: 40, level: 'Low',
            desc: 'تم اكتشاف نموذج تسجيل دخول. تأكد من تفعيل تحديد المعدل (Rate Limiting) لمنع هجمات القوة الغاشمة.',
            rec: 'فعّل تحديد المعدل على نقطة نهاية تسجيل الدخول (مثلاً 5 محاولات كل دقيقة). أضف CAPTCHA بعد عدة محاولات فاشلة.',
            cat: 'أمان المصادقة'
        });
    }
    return findings;
}

// ==================== منسق الفحص الرئيسي ====================

async function performScan(scanId, targetUrl) {
    const parsed = validateURL(targetUrl);
    if (!parsed) {
        scans.get(scanId).error = 'رابط غير صالح. تأكد من أن الرابط يبدأ بـ http:// أو https://';
        scans.get(scanId).status = 'error';
        return;
    }

    const baseUrl = parsed.protocol + '//' + parsed.host;
    const allFindings = [];
    const totalChecks = 12;
    let checkNum = 0;

    function progress(checkName) {
        checkNum++;
        return Math.round((checkNum / totalChecks) * 100);
    }

    try {
        // جلب الصفحة الرئيسية
        scans.get(scanId).currentCheck = 'جاري الاتصال بالموقع...';
        const response = await makeRequest(targetUrl, { timeout: 15000 });

        // 1. رؤوس الأمان
        let f = await checkSecurityHeaders(response.headers);
        updateProgress(scanId, 'تحليل رؤوس الأمان', progress('headers'), f);

        // 2. SSL/TLS
        f = await checkTLS(parsed);
        updateProgress(scanId, 'فحص SSL/TLS', progress('tls'), f);

        // 3. ملفات تعريف الارتباط
        f = await checkCookies(response.headers);
        updateProgress(scanId, 'فحص أمان ملفات تعريف الارتباط', progress('cookies'), f);

        // 4. CORS
        f = await checkCORS(response.headers);
        updateProgress(scanId, 'فحص تكوين CORS', progress('cors'), f);

        // 5. اختراق النقر
        f = await checkClickjacking(response.headers);
        updateProgress(scanId, 'فحص الحماية من اختراق النقر', progress('clickjacking'), f);

        // 6. HSTS
        f = await checkHSTS(response.headers);
        updateProgress(scanId, 'فحص HSTS', progress('hsts'), f);

        // 7. عرض الدليل
        f = await checkDirectoryListing(response.body, response.statusCode);
        updateProgress(scanId, 'كشف عرض الدليل', progress('dirlist'), f);

        // 8. الملفات المكشوفة
        f = await checkExposedFiles(baseUrl);
        updateProgress(scanId, 'فحص الملفات المكشوفة', progress('exposed'), f);

        // 9. كشف معلومات الخادم
        f = await checkServerDisclosure(response.headers);
        updateProgress(scanId, 'فحص كشف معلومات الخادم', progress('info'), f);

        // 10. اكتشاف التقنيات
        f = await detectTechnology(response.headers, response.body);
        updateProgress(scanId, 'اكتشاف التقنيات المستخدمة', progress('tech'), f);

        // 11. DNS
        f = await checkDNS(parsed.hostname);
        updateProgress(scanId, 'فحص أمان DNS', progress('dns'), f);

        // 12. المصادقة
        f = await checkAuthIndicators(response.headers, response.body);
        updateProgress(scanId, 'فحص مؤشرات المصادقة', progress('auth'), f);

        // حساب النقاط
        const findings = scans.get(scanId).findings;
        // إزالة النتائج ذات الخطورة 0 (معلوماتية فقط)
        const realFindings = findings.filter(f => f.severity > 0);
        let score = 100;
        realFindings.forEach(f => {
            if (f.level === 'Critical') score -= 25;
            else if (f.level === 'High') score -= 15;
            else if (f.level === 'Medium') score -= 8;
            else score -= 3;
        });
        score = Math.max(0, Math.min(100, score));

        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
        realFindings.forEach(f => counts[f.level]++);

        let risk = 'منخفض';
        if (score < 40) risk = 'حرج';
        else if (score < 60) risk = 'عالي';
        else if (score < 80) risk = 'متوسط';

        const scan = scans.get(scanId);
        scan.score = score;
        scan.risk = risk;
        scan.counts = counts;
        scan.totalFindings = realFindings.length;
        scan.status = 'done';
        scan.progress = 100;
        scan.completedAt = new Date().toISOString();

    } catch (err) {
        const scan = scans.get(scanId);
        // إذا فشل بعض الفحوصات لكننا حصلنا على نتائج جزئية
        if (scan.findings.length > 0) {
            const realFindings = scan.findings.filter(f => f.severity > 0);
            let score = 100;
            realFindings.forEach(f => {
                if (f.level === 'Critical') score -= 25;
                else if (f.level === 'High') score -= 15;
                else if (f.level === 'Medium') score -= 8;
                else score -= 3;
            });
            score = Math.max(0, Math.min(100, score));
            const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
            realFindings.forEach(f => counts[f.level]++);
            let risk = 'منخفض';
            if (score < 40) risk = 'حرج';
            else if (score < 60) risk = 'عالي';
            else if (score < 80) risk = 'متوسط';
            scan.score = score;
            scan.risk = risk;
            scan.counts = counts;
            scan.totalFindings = realFindings.length;
            scan.status = 'done';
            scan.progress = 100;
            scan.warning = 'بعض الفحوصات لم تكتمل: ' + err.message;
        } else {
            scan.status = 'error';
            scan.error = 'فشل الاتصال بالموقع: ' + err.message;
        }
    }
}

// ==================== مسارات API ====================

// بدء فحص جديد
app.post('/api/scan', (req, res) => {
    const { url } = req.body;
    if (!url) return res.status(400).json({ error: 'الرجاء إدخال رابط الموقع' });

    const parsed = validateURL(url);
    if (!parsed) return res.status(400).json({ error: 'رابط غير صالح' });

    const scanId = crypto.randomBytes(16).toString('hex');
    scans.set(scanId, {
        id: scanId,
        url: url,
        status: 'scanning',
        progress: 0,
        currentCheck: 'جاري البدء...',
        findings: [],
        completedChecks: [],
        score: 0,
        risk: '',
        counts: { Critical: 0, High: 0, Medium: 0, Low: 0 },
        totalFindings: 0,
        createdAt: new Date().toISOString()
    });

    // تشغيل الفحص بشكل غير متزامن
    performScan(scanId, url);

    res.json({ scanId, message: 'بدأ الفحص' });
});

// حالة الفحص
app.get('/api/scan/:id', (req, res) => {
    const scan = scans.get(req.params.id);
    if (!scan) return res.status(404).json({ error: 'الفحص غير موجود' });
    res.json(scan);
});

// حذف فحص
app.delete('/api/scan/:id', (req, res) => {
    scans.delete(req.params.id);
    res.json({ message: 'تم الحذف' });
});

// جميع الفحوصات
app.get('/api/scans', (req, res) => {
    const list = Array.from(scans.values())
        .filter(s => s.status === 'done')
        .map(s => ({
            url: s.url,
            score: s.score,
            risk: s.risk,
            totalFindings: s.totalFindings,
            counts: s.counts,
            date: s.completedAt,
            id: s.id
        }))
        .reverse();
    res.json(list);
});

// ==================== تشغيل السيرفر ====================
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`\n  ╔══════════════════════════════════════════╗`);
    console.log(`  ║   عين النسر - اكتشاف الثغرات الأمنية     ║`);
    console.log(`  ║   CyberGuard AI Security Scanner          ║`);
    console.log(`  ╠══════════════════════════════════════════╣`);
    console.log(`  ║   السيرفر يعمل على المنفذ: ${PORT}            ║`);
    console.log(`  ║   افتح المتصفح: http://localhost:${PORT}     ║`);
    console.log(`  ╚══════════════════════════════════════════╝\n`);
});