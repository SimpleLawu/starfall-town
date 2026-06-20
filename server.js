/**
 * ============================================================
 *  星落镇 (Starfall Town) - 安全游戏服务器
 *  提供：身份鉴权、数据交互检验、异常行为检测
 * ============================================================
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ==================== 加载 .env 文件（简易实现，避免依赖 dotenv） ====================
try {
    const envPath = path.join(__dirname, '.env');
    if (fs.existsSync(envPath)) {
        const envContent = fs.readFileSync(envPath, 'utf-8');
        for (const line of envContent.split('\n')) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            const eqIdx = trimmed.indexOf('=');
            if (eqIdx === -1) continue;
            const key = trimmed.slice(0, eqIdx).trim();
            const val = trimmed.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
            if (key && !(key in process.env)) {
                process.env[key] = val;
            }
        }
        console.log('[env] 已加载 .env 文件');
    }
} catch (e) {
    console.warn('[env] 加载 .env 失败:', e.message);
}

// ==================== 配置 ====================
const PORT = process.env.PORT || 3000;  // 云部署平台通过 PORT 注入端口
const HOST = process.env.HOST || '0.0.0.0';  // 云平台需监听 0.0.0.0
const SESSION_TIMEOUT = 30 * 60 * 1000; // 30分钟会话超时
const MAX_LOGIN_ATTEMPTS = 5;           // 最大登录尝试次数
const LOGIN_LOCKOUT_TIME = 15 * 60 * 1000; // 登录锁定时间（15分钟）
const RATE_LIMIT_WINDOW = 1000;         // 速率限制窗口（1秒）
const MAX_REQUESTS_PER_WINDOW = 10;     // 每秒最大请求数
const TOKEN_SECRET = 'starfall_secret_' + Date.now().toString(36);
const MAX_USERNAME_LENGTH = 32;
const MAX_PASSWORD_LENGTH = 128;
const MIN_PASSWORD_LENGTH = 6;

// ==================== MIME类型 ====================
const mime = {
    'html': 'text/html; charset=utf-8',
    'js': 'application/javascript; charset=utf-8',
    'css': 'text/css; charset=utf-8',
    'png': 'image/png',
    'jpg': 'image/jpeg',
    'gif': 'image/gif',
    'svg': 'image/svg+xml',
    'json': 'application/json; charset=utf-8'
};

// ==================== 数据存储（内存） ====================
const users = {};          // { username: { passwordHash, salt, createdAt, loginAttempts, lockedUntil } }
const sessions = {};       // { token: { username, createdAt, lastAccess, ip } }
const rateLimitMap = {};   // { ip: { count, resetTime } }
const actionLogs = [];     // 行为日志（最多保留1000条）
const MAX_LOGS = 1000;

// ==================== 工具函数 ====================

/** 哈希密码 */
function hashPassword(password, salt) {
    return crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512').toString('hex');
}

/** 生成随机盐 */
function generateSalt() {
    return crypto.randomBytes(32).toString('hex');
}

/** 生成会话Token */
function generateToken() {
    return crypto.randomBytes(48).toString('hex');
}

/** 获取客户端IP */
function getClientIP(req) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) return forwarded.split(',')[0].trim();
    return req.socket.remoteAddress || '127.0.0.1';
}

/** 清理过期会话 */
function cleanSessions() {
    const now = Date.now();
    for (const [token, session] of Object.entries(sessions)) {
        if (now - session.lastAccess > SESSION_TIMEOUT) {
            delete sessions[token];
        }
    }
}

/** 记录行为日志 */
function logAction(level, category, message, data = {}) {
    const entry = {
        timestamp: new Date().toISOString(),
        level,    // info, warn, error
        category, // auth, data, behavior, system
        message,
        data
    };
    actionLogs.unshift(entry);
    if (actionLogs.length > MAX_LOGS) actionLogs.pop();
    console.log(`[${level.toUpperCase()}][${category}] ${message}`, data);
}

/** 安全清理字符串（防XSS/注入） */
function sanitize(str) {
    if (typeof str !== 'string') return '';
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;')
        .replace(/\//g, '&#x2F;');
}

/** 验证用户名格式 */
function validateUsername(username) {
    if (!username || typeof username !== 'string') return { valid: false, reason: '用户名不能为空' };
    if (username.length < 2) return { valid: false, reason: '用户名至少2个字符' };
    if (username.length > MAX_USERNAME_LENGTH) return { valid: false, reason: '用户名最长32个字符' };
    if (!/^[a-zA-Z0-9_\u4e00-\u9fa5]+$/.test(username)) return { valid: false, reason: '用户名只能包含字母、数字、下划线和中文' };
    return { valid: true };
}

/** 验证密码格式 */
function validatePassword(password) {
    if (!password || typeof password !== 'string') return { valid: false, reason: '密码不能为空' };
    if (password.length < MIN_PASSWORD_LENGTH) return { valid: false, reason: '密码至少6个字符' };
    if (password.length > MAX_PASSWORD_LENGTH) return { valid: false, reason: '密码最长128个字符' };
    return { valid: true };
}

// ==================== 速率限制 ====================

function checkRateLimit(ip) {
    const now = Date.now();
    if (!rateLimitMap[ip]) {
        rateLimitMap[ip] = { count: 1, resetTime: now + RATE_LIMIT_WINDOW };
        return { allowed: true };
    }
    
    const entry = rateLimitMap[ip];
    if (now > entry.resetTime) {
        entry.count = 1;
        entry.resetTime = now + RATE_LIMIT_WINDOW;
        return { allowed: true };
    }
    
    entry.count++;
    if (entry.count > MAX_REQUESTS_PER_WINDOW) {
        return { allowed: false, retryAfter: Math.ceil((entry.resetTime - now) / 1000) };
    }
    
    return { allowed: true };
}

// ==================== 数据完整性校验 ====================

/** 生成数据哈希签名 */
function generateDataHash(data) {
    const json = typeof data === 'string' ? data : JSON.stringify(data);
    return crypto.createHmac('sha256', TOKEN_SECRET).update(json).digest('hex');
}

/** 校验数据完整性 */
function verifyDataIntegrity(data, signature) {
    const expected = generateDataHash(data);
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

/** 校验存档数据结构合法性 */
function validateSaveData(data) {
    const errors = [];
    
    // 类型检查
    if (typeof data.gold !== 'number' || !isFinite(data.gold) || data.gold < 0) {
        errors.push('gold值异常');
    }
    if (typeof data.reputation !== 'number' || data.reputation < 0 || data.reputation > 100) {
        errors.push('reputation值异常');
    }
    if (typeof data.energy !== 'number' || data.energy < 0 || data.energy > 200) {
        errors.push('energy值异常');
    }
    if (typeof data.day !== 'number' || data.day < 1 || data.day > 9999) {
        errors.push('day值异常');
    }
    
    // 数组字段检查
    if (data.inventory && !Array.isArray(data.inventory)) {
        errors.push('inventory类型异常');
    }
    if (data.activeQuests && !Array.isArray(data.activeQuests)) {
        errors.push('activeQuests类型异常');
    }
    if (data.completedQuests && !Array.isArray(data.completedQuests)) {
        errors.push('completedQuests类型异常');
    }
    
    // 物品数量合理性检查
    if (Array.isArray(data.inventory)) {
        for (const item of data.inventory) {
            if (!item.id || typeof item.count !== 'number' || item.count < 0 || item.count > 999999) {
                errors.push(`物品${item.id || '未知'}数量异常: ${item.count}`);
            }
        }
    }
    
    return { valid: errors.length === 0, errors };
}

/** 检测异常数值变化 */
function detectAnomalousChanges(oldData, newData) {
    const anomalies = [];
    
    if (oldData && newData) {
        // 金币异常增长
        const goldDiff = newData.gold - oldData.gold;
        if (goldDiff > 100000) {
            anomalies.push(`金币异常增长: ${oldData.gold} -> ${newData.gold} (+${goldDiff})`);
        }
        
        // 声望异常变化
        const repDiff = newData.reputation - oldData.reputation;
        if (Math.abs(repDiff) > 50) {
            anomalies.push(`声望异常变化: ${oldData.reputation} -> ${newData.reputation} (${repDiff > 0 ? '+' : ''}${repDiff})`);
        }
        
        // 天数跳跃
        const dayDiff = newData.day - oldData.day;
        if (dayDiff > 30) {
            anomalies.push(`天数异常跳跃: ${oldData.day} -> ${newData.day} (+${dayDiff})`);
        }
        
        // 物品数量突变
        if (Array.isArray(oldData.inventory) && Array.isArray(newData.inventory)) {
            const oldMap = {};
            for (const item of oldData.inventory) oldMap[item.id] = item.count;
            for (const item of newData.inventory) {
                const oldCount = oldMap[item.id] || 0;
                if (item.count - oldCount > 1000) {
                    anomalies.push(`物品${item.id}数量突变: ${oldCount} -> ${item.count}`);
                }
            }
        }
    }
    
    return anomalies;
}

// ==================== 会话认证中间件 ====================

function authenticateRequest(req) {
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return { authenticated: false, reason: '缺少认证Token' };
    }
    
    const token = authHeader.slice(7);
    const session = sessions[token];
    
    if (!session) {
        return { authenticated: false, reason: 'Token无效或已过期' };
    }
    
    if (Date.now() - session.lastAccess > SESSION_TIMEOUT) {
        delete sessions[token];
        return { authenticated: false, reason: '会话已超时，请重新登录' };
    }
    
    // 更新最后访问时间
    session.lastAccess = Date.now();
    
    return { authenticated: true, username: session.username, token };
}

// ==================== 请求解析 ====================

function parseBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', chunk => {
            // 限制请求体大小
            if (Buffer.concat(chunks).length + chunk.length > 1024 * 1024) {
                reject(new Error('请求体过大'));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const body = Buffer.concat(chunks).toString();
                resolve(body ? JSON.parse(body) : {});
            } catch (e) {
                reject(new Error('请求体JSON解析失败'));
            }
        });
        req.on('error', reject);
    });
}

// ==================== 响应工具 ====================

function sendJSON(res, status, data) {
    const json = JSON.stringify(data);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(json),
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Cache-Control': 'no-store'
    });
    res.end(json);
}

function sendFile(res, filePath) {
    const ext = path.extname(filePath).slice(1);
    fs.readFile(filePath, (err, data) => {
        if (err) {
            sendJSON(res, 404, { error: '文件不存在' });
        } else {
            res.writeHead(200, {
                'Content-Type': mime[ext] || 'text/plain',
                'Content-Length': data.length,
                'Cache-Control': ext === 'html' || ext === 'js' ? 'no-cache' : 'public, max-age=3600'
            });
            res.end(data);
        }
    });
}

// ==================== API路由处理 ====================

async function handleAPI(req, res, pathname) {
    // CORS预检
    if (req.method === 'OPTIONS') {
        res.writeHead(204, {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization'
        });
        res.end();
        return;
    }
    
    const ip = getClientIP(req);
    
    // 速率限制检查
    const rateCheck = checkRateLimit(ip);
    if (!rateCheck.allowed) {
        sendJSON(res, 429, {
            error: '请求过于频繁',
            retryAfter: rateCheck.retryAfter
        });
        logAction('warn', 'rate_limit', `IP ${ip} 触发速率限制`);
        return;
    }
    
    // ──────────────────── 认证接口 ────────────────────
    
    // POST /api/auth/register - 注册
    if (pathname === '/api/auth/register' && req.method === 'POST') {
        try {
            const body = await parseBody(req);
            const username = (body.username || '').trim();
            const password = body.password || '';
            
            // 输入验证
            const userCheck = validateUsername(username);
            if (!userCheck.valid) {
                return sendJSON(res, 400, { error: userCheck.reason });
            }
            
            const passCheck = validatePassword(password);
            if (!passCheck.valid) {
                return sendJSON(res, 400, { error: passCheck.reason });
            }
            
            // 检查用户是否已存在
            if (users[username]) {
                logAction('warn', 'auth', '注册失败：用户已存在', { username, ip });
                return sendJSON(res, 409, { error: '用户名已被注册' });
            }
            
            // 创建用户
            const salt = generateSalt();
            const passwordHash = hashPassword(password, salt);
            
            users[username] = {
                passwordHash,
                salt,
                createdAt: Date.now(),
                loginAttempts: 0,
                lockedUntil: null,
                totalLogins: 0,
                lastLogin: null,
                savedData: null
            };
            
            logAction('info', 'auth', '用户注册成功', { username, ip });
            sendJSON(res, 201, { message: '注册成功', username });
            
        } catch (e) {
            logAction('error', 'auth', '注册处理异常', { error: e.message, ip });
            sendJSON(res, 400, { error: '请求格式错误' });
        }
    }
    
    // POST /api/auth/login - 登录
    else if (pathname === '/api/auth/login' && req.method === 'POST') {
        try {
            const body = await parseBody(req);
            const username = (body.username || '').trim();
            const password = body.password || '';
            
            // 检查用户存在
            const user = users[username];
            if (!user) {
                logAction('warn', 'auth', '登录失败：用户不存在', { username, ip });
                return sendJSON(res, 401, { error: '用户名或密码错误' });
            }
            
            // 检查是否被锁定
            if (user.lockedUntil && Date.now() < user.lockedUntil) {
                const remaining = Math.ceil((user.lockedUntil - Date.now()) / 1000);
                logAction('warn', 'auth', '登录被拒：账户锁定', { username, remaining, ip });
                return sendJSON(res, 423, {
                    error: `账户已被临时锁定，请${remaining}秒后重试`,
                    lockedUntil: user.lockedUntil
                });
            }
            
            // 验证密码
            const hash = hashPassword(password, user.salt);
            if (hash !== user.passwordHash) {
                user.loginAttempts++;
                logAction('warn', 'auth', '登录失败：密码错误', { username, attempts: user.loginAttempts, ip });
                
                // 达到最大尝试次数，锁定账户
                if (user.loginAttempts >= MAX_LOGIN_ATTEMPTS) {
                    user.lockedUntil = Date.now() + LOGIN_LOCKOUT_TIME;
                    logAction('error', 'auth', '账户已锁定', { username, ip });
                    return sendJSON(res, 423, {
                        error: `密码错误次数过多，账户已锁定15分钟`,
                        lockedUntil: user.lockedUntil
                    });
                }
                
                return sendJSON(res, 401, { error: '用户名或密码错误' });
            }
            
            // 登录成功
            user.loginAttempts = 0;
            user.lockedUntil = null;
            user.totalLogins++;
            user.lastLogin = Date.now();
            
            // 创建会话
            const token = generateToken();
            sessions[token] = {
                username,
                createdAt: Date.now(),
                lastAccess: Date.now(),
                ip
            };
            
            // 返回用户数据（含服务端存档）
            const responseData = {
                token,
                username,
                createdAt: user.createdAt,
                totalLogins: user.totalLogins,
                savedData: user.savedData
            };
            
            // 生成数据签名
            const signature = generateDataHash(responseData);
            
            logAction('info', 'auth', '用户登录成功', { username, totalLogins: user.totalLogins, ip });
            sendJSON(res, 200, { ...responseData, signature });
            
        } catch (e) {
            logAction('error', 'auth', '登录处理异常', { error: e.message, ip });
            sendJSON(res, 400, { error: '请求格式错误' });
        }
    }
    
    // POST /api/auth/logout - 登出
    else if (pathname === '/api/auth/logout' && req.method === 'POST') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        const token = req.headers['authorization'].slice(7);
        delete sessions[token];
        
        logAction('info', 'auth', '用户登出', { username: auth.username, ip });
        sendJSON(res, 200, { message: '已登出' });
    }
    
    // GET /api/auth/session - 验证会话
    else if (pathname === '/api/auth/session' && req.method === 'GET') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        sendJSON(res, 200, {
            authenticated: true,
            username: auth.username,
            serverTime: Date.now()
        });
    }
    
    // ──────────────────── 数据交互接口 ────────────────────
    
    // POST /api/data/save - 云端存档（带完整性校验）
    else if (pathname === '/api/data/save' && req.method === 'POST') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        try {
            const body = await parseBody(req);
            const { saveData, clientHash, timestamp } = body;
            
            if (!saveData) {
                return sendJSON(res, 400, { error: '缺少存档数据' });
            }
            
            // 校验客户端哈希
            const expectedHash = generateDataHash(saveData);
            if (clientHash && clientHash !== expectedHash) {
                logAction('error', 'data', '存档哈希校验失败', { username: auth.username, ip });
                return sendJSON(res, 400, { error: '数据完整性校验失败，存档可能被篡改' });
            }
            
            // 校验数据结构
            const validation = validateSaveData(saveData);
            if (!validation.valid) {
                logAction('error', 'data', '存档数据结构异常', {
                    username: auth.username,
                    errors: validation.errors,
                    ip
                });
                return sendJSON(res, 400, {
                    error: '存档数据格式异常',
                    details: validation.errors
                });
            }
            
            // 异常变化检测
            const oldData = users[auth.username].savedData;
            const anomalies = detectAnomalousChanges(oldData, saveData);
            if (anomalies.length > 0) {
                logAction('warn', 'behavior', '检测到存档异常变化', {
                    username: auth.username,
                    anomalies,
                    ip
                });
                // 记录但不阻止保存（可能是正常游戏行为）
            }
            
            // 保存数据
            users[auth.username].savedData = saveData;
            
            // 生成服务端哈希
            const serverHash = generateDataHash(saveData);
            
            logAction('info', 'data', '存档保存成功', { username: auth.username, hash: serverHash.slice(0, 8) });
            sendJSON(res, 200, {
                message: '保存成功',
                serverHash,
                serverTime: Date.now(),
                warnings: anomalies.length > 0 ? anomalies : undefined
            });
            
        } catch (e) {
            logAction('error', 'data', '存档保存异常', { error: e.message, ip });
            sendJSON(res, 400, { error: '请求格式错误' });
        }
    }
    
    // GET /api/data/load - 云端加载存档
    else if (pathname === '/api/data/load' && req.method === 'GET') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        const savedData = users[auth.username].savedData;
        if (!savedData) {
            return sendJSON(res, 404, { error: '没有云端存档' });
        }
        
        const serverHash = generateDataHash(savedData);
        
        logAction('info', 'data', '存档加载', { username: auth.username });
        sendJSON(res, 200, {
            saveData: savedData,
            serverHash,
            serverTime: Date.now()
        });
    }
    
    // POST /api/data/verify - 校验客户端数据一致性
    else if (pathname === '/api/data/verify' && req.method === 'POST') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        try {
            const body = await parseBody(req);
            const { data, hash, dataType } = body;
            
            const expectedHash = generateDataHash(data);
            const valid = expectedHash === hash;
            
            if (!valid) {
                logAction('warn', 'data', '数据校验不通过', {
                    username: auth.username,
                    dataType,
                    ip
                });
            }
            
            sendJSON(res, 200, {
                valid,
                dataType,
                serverTime: Date.now()
            });
            
        } catch (e) {
            sendJSON(res, 400, { error: '请求格式错误' });
        }
    }
    
    // ──────────────────── 异常行为上报接口 ────────────────────
    
    // POST /api/security/report - 上报异常行为
    else if (pathname === '/api/security/report' && req.method === 'POST') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        try {
            const body = await parseBody(req);
            const { category, message, details } = body;
            
            if (!category || !message) {
                return sendJSON(res, 400, { error: '缺少必要字段' });
            }
            
            // 限制消息长度
            const safeMessage = sanitize(message).slice(0, 500);
            const safeCategory = sanitize(category).slice(0, 50);
            
            logAction('warn', safeCategory, safeMessage, {
                username: auth.username,
                ip,
                details: details ? JSON.stringify(details).slice(0, 500) : undefined
            });
            
            sendJSON(res, 200, { message: '异常报告已记录' });
            
        } catch (e) {
            sendJSON(res, 400, { error: '请求格式错误' });
        }
    }
    
    // GET /api/security/logs - 获取安全日志（管理员功能，此处简化）
    else if (pathname === '/api/security/logs' && req.method === 'GET') {
        const auth = authenticateRequest(req);
        if (!auth.authenticated) {
            return sendJSON(res, 401, { error: auth.reason });
        }
        
        // 只返回当前用户相关的日志
        const userLogs = actionLogs.filter(log =>
            log.data && log.data.username === auth.username
        ).slice(0, 50);
        
        sendJSON(res, 200, { logs: userLogs });
    }
    
    // ──────────────────── 系统状态接口 ────────────────────

    // GET /api/system/status - 服务状态
    else if (pathname === '/api/system/status' && req.method === 'GET') {
        sendJSON(res, 200, {
            status: 'running',
            uptime: process.uptime(),
            activeSessions: Object.keys(sessions).length,
            totalUsers: Object.keys(users).length,
            serverTime: Date.now()
        });
    }

    // ──────────────────── LLM 对话代理（AI 叙事核心） ────────────────────

    // POST /api/llm/chat - NPC AI 对话生成
    else if (pathname === '/api/llm/chat' && req.method === 'POST') {
        // 鉴权（可选：允许游客体验，但做速率限制）
        const ip = getClientIP(req);
        const body = await parseBody(req).catch(() => ({}));
        const { npcId, npcProfile, gameState, playerInput, history } = body;

        if (!npcId || !playerInput) {
            return sendJSON(res, 400, { error: '缺少 npcId 或 playerInput' });
        }

        // 输入长度限制
        const safeInput = String(playerInput).slice(0, 500);
        if (!safeInput.trim()) {
            return sendJSON(res, 400, { error: '输入为空' });
        }

        const apiKey = process.env.ZHIPU_API_KEY;
        if (!apiKey) {
            return sendJSON(res, 503, { error: 'LLM 服务未配置', fallback: true });
        }

        // 构造 system prompt：NPC 人格 + 世界观 + 当前游戏状态
        const systemPrompt = buildNpcSystemPrompt(npcId, npcProfile, gameState);
        // 构造消息序列：最近几轮历史 + 当前输入
        const messages = [{ role: 'system', content: systemPrompt }];
        if (Array.isArray(history)) {
            for (const h of history.slice(-8)) {
                if (h.role && h.content) {
                    messages.push({ role: h.role, content: String(h.content).slice(0, 500) });
                }
            }
        }
        messages.push({ role: 'user', content: safeInput });

        try {
            const llmResp = await callZhipuLLM(apiKey, messages);
            logAction('info', 'llm', 'NPC AI 对话生成', { npcId, ip, tokens: llmResp.usage?.total_tokens });
            sendJSON(res, 200, {
                reply: llmResp.content,
                usage: llmResp.usage,
                model: 'glm-5.2'
            });
        } catch (e) {
            logAction('error', 'llm', 'LLM 调用失败', { npcId, error: e.message, ip });
            sendJSON(res, 502, { error: 'LLM 调用失败: ' + e.message, fallback: true });
        }
    }

    // POST /api/llm/emergent - 涌现式支线生成
    else if (pathname === '/api/llm/emergent' && req.method === 'POST') {
        const body = await parseBody(req).catch(() => ({}));
        const { gameState } = body;

        const apiKey = process.env.ZHIPU_API_KEY;
        if (!apiKey) {
            return sendJSON(res, 503, { error: 'LLM 服务未配置', fallback: true });
        }

        const systemPrompt = buildEmergentSystemPrompt();
        const userPrompt = buildEmergentUserPrompt(gameState);
        const messages = [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt }
        ];

        try {
            const llmResp = await callZhipuLLM(apiKey, messages, 1500, 0.85);
            logAction('info', 'llm', '涌现式支线生成', { ip: getClientIP(req) });
            sendJSON(res, 200, {
                quests: llmResp.content,
                usage: llmResp.usage,
                model: 'glm-5.2'
            });
        } catch (e) {
            logAction('error', 'llm', '涌现式生成失败', { error: e.message });
            sendJSON(res, 502, { error: 'LLM 调用失败: ' + e.message, fallback: true });
        }
    }

    // ──────────────────── 未知API ────────────────────
    else {
        sendJSON(res, 404, { error: 'API端点不存在' });
    }
}

// ==================== LLM 辅助函数 ====================

/** 构造 NPC 对话 system prompt */
function buildNpcSystemPrompt(npcId, npcProfile, gameState) {
    const p = npcProfile || {};
    const gs = gameState || {};
    const parts = [];

    parts.push('你是奇幻文字冒险游戏「星落镇」中的一名 NPC，正在与玩家（旅行者）对话。');
    parts.push(`你的角色 ID：${npcId}`);
    if (p.name) parts.push(`你的名字：${p.name}`);
    if (p.title) parts.push(`你的身份：${p.title}`);
    if (p.backstory) parts.push(`你的背景故事：${p.backstory}`);
    if (p.personality) {
        if (p.personality.traits) parts.push(`你的性格特质：${p.personality.traits.join('、')}`);
        if (p.personality.speakingStyle) parts.push(`你的说话风格：${p.personality.speakingStyle}`);
        if (p.personality.likes) parts.push(`你喜欢：${p.personality.likes.join('、')}`);
        if (p.personality.dislikes) parts.push(`你厌恶：${p.personality.dislikes.join('、')}`);
    }
    if (Array.isArray(p.knowledge) && p.knowledge.length > 0) {
        parts.push(`你知道的秘密/知识：\n- ${p.knowledge.join('\n- ')}`);
    }

    // 游戏状态上下文
    const rel = gs.npcRelations?.[npcId];
    if (typeof rel === 'number') {
        parts.push(`你与旅行者的好感度：${rel}（0 为陌生，30+ 为朋友，60+ 为挚友，负数为厌恶）`);
    }
    if (gs.day) parts.push(`当前是第 ${gs.day} 天，时段：${gs.timeOfDay || '早晨'}`);
    if (gs.gamePhase) parts.push(`剧情阶段：${gs.gamePhase}`);
    if (Array.isArray(gs.completedQuests) && gs.completedQuests.length > 0) {
        parts.push(`旅行者已完成的任务：${gs.completedQuests.join('、')}`);
    }
    if (gs.flags && Object.keys(gs.flags).length > 0) {
        const flagSummary = Object.entries(gs.flags).slice(-10).map(([k, v]) => `${k}=${v}`).join('、');
        parts.push(`最近的事件标记：${flagSummary}`);
    }

    parts.push('\n要求：');
    parts.push('1. 始终以第一人称用中文回应，符合角色性格与说话风格。');
    parts.push('2. 回复控制在 80 字以内，简洁有戏味。');
    parts.push('3. 不要跳出角色，不要提及"AI"、"程序"、"游戏"等元概念。');
    parts.push('4. 如果旅行者的问题触及你不知道的事，按角色性格自然回避或表示不知情。');
    parts.push('5. 可适当推进剧情或透露知识库中的秘密（根据好感度决定深度）。');

    return parts.join('\n');
}

/** 构造涌现式支线 system prompt */
function buildEmergentSystemPrompt() {
    return `你是奇幻文字冒险游戏「星落镇」的叙事生成器。
玩家正在探索一个融合经营模拟与剧情驱动的开放世界。

你的任务：根据玩家当前的游戏状态，生成 1-2 个"涌现式"支线任务引子。
要求：
1. 每个引子包含：标题、发起 NPC（从已发现地点的 NPC 中选）、引子文本（50字内）、任务目标（一句话）、建议奖励。
2. 任务必须与玩家当前状态有逻辑关联（如声望高 → 商会求助；好感度某 NPC 高 → 该 NPC 私事委托）。
3. 严格输出 JSON 数组格式，不要任何额外文字。
4. 示例输出：
[{"title":"草药师的急单","npcId":"herbalist_lin","intro":"林婆婆急忙找你：星泪湖畔的月光草开花了，但暗影兽也在那里出没...","objective":"前往星泪湖畔采集5株月光草","reward":"50金币+星露花种子"}]

只输出 JSON，不要解释。`;
}

/** 构造涌现式支线 user prompt */
function buildEmergentUserPrompt(gameState) {
    const gs = gameState || {};
    const parts = ['当前玩家状态：'];
    parts.push(`天数：${gs.day || 1}`);
    parts.push(`声望：${gs.reputation || 0}`);
    parts.push(`金币：${gs.gold || 0}`);
    parts.push(`剧情阶段：${gs.gamePhase || 'intro'}`);
    parts.push(`当前位置：${gs.currentLocation || 'plaza'}`);
    if (Array.isArray(gs.discoveredLocations)) {
        parts.push(`已发现地点：${gs.discoveredLocations.join('、')}`);
    }
    if (gs.npcRelations) {
        const rels = Object.entries(gs.npcRelations).map(([k, v]) => `${k}(${v})`).join('、');
        parts.push(`NPC 好感度：${rels}`);
    }
    if (Array.isArray(gs.completedQuests)) {
        parts.push(`已完成任务：${gs.completedQuests.join('、')}`);
    }
    if (Array.isArray(gs.activeQuests)) {
        parts.push(`进行中任务：${gs.activeQuests.join('、')}`);
    }
    parts.push('\n请生成 1-2 个涌现式支线任务引子（纯 JSON 数组）：');
    return parts.join('\n');
}

/** 调用智谱 GLM API */
async function callZhipuLLM(apiKey, messages, maxTokens = 800, temperature = 0.8) {
    const https = require('https');
    const url = new URL('https://open.bigmodel.cn/api/paas/v4/chat/completions');

    const reqBody = JSON.stringify({
        model: 'glm-5.2',
        messages: messages,
        temperature: temperature,
        max_tokens: maxTokens,
        stream: false
    });

    return new Promise((resolve, reject) => {
        const req = https.request(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${apiKey}`
            },
            timeout: 20000
        }, (resp) => {
            let data = '';
            resp.on('data', chunk => data += chunk);
            resp.on('end', () => {
                if (resp.statusCode !== 200) {
                    reject(new Error(`GLM API ${resp.statusCode}: ${data.slice(0, 200)}`));
                    return;
                }
                try {
                    const json = JSON.parse(data);
                    const content = json.choices?.[0]?.message?.content || '';
                    resolve({
                        content: content,
                        usage: json.usage || null
                    });
                } catch (e) {
                    reject(new Error('GLM 响应解析失败: ' + e.message));
                }
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('GLM 请求超时')); });
        req.write(reqBody);
        req.end();
    });
}

// ==================== 主服务器 ====================

// 定时清理过期会话（每5分钟）
setInterval(cleanSessions, 5 * 60 * 1000);

const server = http.createServer((req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    
    // API路由
    if (pathname.startsWith('/api/')) {
        handleAPI(req, res, pathname).catch(err => {
            logAction('error', 'system', '未处理的API异常', { error: err.message });
            sendJSON(res, 500, { error: '服务器内部错误' });
        });
        return;
    }
    
    // 静态文件服务
    let file = pathname === '/' ? 'index.html' : pathname.slice(1);
    
    // 安全检查：防止路径穿越
    const normalized = path.normalize(file);
    if (normalized.includes('..')) {
        logAction('error', 'security', '检测到路径穿越攻击', { path: file, ip: getClientIP(req) });
        res.writeHead(403);
        res.end('403 Forbidden');
        return;
    }
    
    file = path.join(__dirname, normalized);
    sendFile(res, file);
});

server.listen(PORT, HOST, () => {
    console.log('='.repeat(60));
    console.log('  星落镇 (Starfall Town) - 安全游戏服务器');
    console.log(`  监听: http://${HOST}:${PORT}`);
    console.log('  安全功能: ✅ 身份鉴权 ✅ 数据校验 ✅ 异常检测');
    console.log('='.repeat(60));
});

module.exports = server;
