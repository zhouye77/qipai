"use strict";
/* 棋牌合集兑换后端（测试版）：Node 只用内置 http，不装依赖。
   验码/发码与旧生成器同一套算法、同一密钥（RC4+Base32+FNV-1a）。
   密钥只放在这里，绝不在前端出现。账本 ledger.json 记兑换次数（不提交）。 */
var http = require("http");
var fs = require("fs");
var path = require("path");

var CODE_KEY="qp2-nightfield-2026";
var CODE_B32="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function codeUtf8Encode(s){
  var out=[],i=0;s=String(s);
  while(i<s.length){
    var c=s.charCodeAt(i++),cp=c;
    if(c>=0xD800&&c<=0xDBFF&&i<s.length){var lo=s.charCodeAt(i);if(lo>=0xDC00&&lo<=0xDFFF){cp=0x10000+((c-0xD800)<<10)+(lo-0xDC00);i++}}
    if(cp<0x80)out.push(cp);
    else if(cp<0x800)out.push(0xC0|(cp>>6),0x80|(cp&63));
    else if(cp<0x10000)out.push(0xE0|(cp>>12),0x80|((cp>>6)&63),0x80|(cp&63));
    else out.push(0xF0|(cp>>18),0x80|((cp>>12)&63),0x80|((cp>>6)&63),0x80|(cp&63));
  }
  return out;
}
function codeUtf8Decode(bytes){
  var s="",i=0;
  while(i<bytes.length){
    var b=bytes[i++],cp=0,need=0;
    if(b<0x80){cp=b;need=0}
    else if(b>=0xC2&&b<=0xDF){cp=b&0x1F;need=1}
    else if(b>=0xE0&&b<=0xEF){cp=b&0x0F;need=2}
    else if(b>=0xF0&&b<=0xF4){cp=b&0x07;need=3}
    else return null;
    for(var k=0;k<need;k++){
      if(i>=bytes.length)return null;
      var cb=bytes[i++];
      if((cb&0xC0)!==0x80)return null;
      cp=(cp<<6)|(cb&0x3F);
    }
    if(cp>=0xD800&&cp<=0xDFFF)return null;
    if(cp>0x10FFFF)return null;
    if(cp>=0x10000){cp-=0x10000;s+=String.fromCharCode(0xD800+(cp>>10),0xDC00+(cp&0x3FF))}
    else s+=String.fromCharCode(cp);
  }
  return s;
}
function codeRc4(keyBytes,dataBytes){
  var S=[],i,j=0,t;
  for(i=0;i<256;i++)S[i]=i;
  for(i=0;i<256;i++){j=(j+S[i]+keyBytes[i%keyBytes.length])&255;t=S[i];S[i]=S[j];S[j]=t}
  var out=[],a=0,b=0;
  for(var k=0;k<dataBytes.length;k++){a=(a+1)&255;b=(b+S[a])&255;t=S[a];S[a]=S[b];S[b]=t;out.push(dataBytes[k]^S[(S[a]+S[b])&255])}
  return out;
}
function codeBase32Encode(bytes){
  var out="",buf=0,bits=0;
  for(var i=0;i<bytes.length;i++){buf=(buf<<8)|bytes[i];bits+=8;while(bits>=5){bits-=5;out+=CODE_B32[(buf>>>bits)&31]}buf&=(1<<bits)-1}
  if(bits>0)out+=CODE_B32[(buf<<(5-bits))&31];
  return out;
}
function codeBase32Decode(str){
  if(str.length%8===1)return null;
  var out=[],buf=0,bits=0;
  for(var i=0;i<str.length;i++){
    var idx=CODE_B32.indexOf(str.charAt(i));
    if(idx<0)return null;
    buf=(buf<<5)|idx;bits+=5;
    if(bits>=8){bits-=8;out.push((buf>>>bits)&255)}
    buf&=(bits>0)?(1<<bits)-1:0;
  }
  if(bits>0&&buf!==0)return null;
  return out;
}
function codeFnv1a(bytes){
  var h=2166136261;
  for(var i=0;i<bytes.length;i++){h^=bytes[i];h=Math.imul(h,16777619)>>>0}
  return h>>>0;
}
function codeSignature(cipherBytes){
  var input=cipherBytes.concat(codeUtf8Encode(CODE_KEY));
  var h=codeFnv1a(input);
  var b=[(h>>>24)&255,(h>>>16)&255,(h>>>8)&255,h&255];
  /* 4 字节哈希单独 Base32 只有 7 位，补首字节成一个完整 5 字节组，恰好 8 位签名。 */
  return codeBase32Encode(b.concat([b[0]]));
}
/* 验码（只读）：游戏端只做解析与签名校验，不含任何签发能力；码由外部生成器按同一格式签发。 */
function qpParseCode(str){
  if(typeof str!=="string")return null;
  var clean=str.replace(/[\s\-]/g,"").toUpperCase();
  if(clean.slice(0,3)!=="QP2")return null;
  var rest=clean.slice(3);
  if(rest.length<=8)return null;
  var cipherB32=rest.slice(0,-8),sig=rest.slice(-8);
  if(!/^[A-Z2-7]+$/.test(cipherB32))return null;
  var cipher=codeBase32Decode(cipherB32);
  if(!cipher)return null;
  if(codeSignature(cipher)!==sig)return null;
  var text=codeUtf8Decode(codeRc4(codeUtf8Encode(CODE_KEY),cipher));
  if(text===null)return null;
  var obj=null;
  try{obj=JSON.parse(text)}catch(e){return null}
  if(!obj||typeof obj!=="object"||obj.v!==2)return null;
  if(obj.t!=="b"&&obj.t!=="g")return null;
  if(typeof obj.d!=="string")return null;
  if(typeof obj.e!=="string")return null;
  if(obj.e!==""&&!/^\d{8}$/.test(obj.e))return null;
  if(obj.e!==""){var mo=parseInt(obj.e.slice(4,6),10),da=parseInt(obj.e.slice(6,8),10);if(mo<1||mo>12||da<1||da>31)return null}
  if(typeof obj.u!=="number"||Math.floor(obj.u)!==obj.u||obj.u<1)return null;
  if(obj.t==="b"&&obj.u!==1)return null;
  if(typeof obj.c!=="number"||Math.floor(obj.c)!==obj.c||obj.c<=0)return null;
  if(typeof obj.s!=="string"||obj.s.length!==6)return null;
  return {v:2,t:obj.t,d:obj.d,e:obj.e,u:obj.u,c:obj.c,s:obj.s};
}
function qpCodeKey(str){
  if(typeof str!=="string")return "";
  var clean=str.replace(/[\s\-]/g,"").toUpperCase();
  return clean.length>=8?clean.slice(-8):"";
}

var LEDGER_FILE = path.join(__dirname, "ledger.json");
var ledger = { codes: {} };
try {
  var raw = fs.readFileSync(LEDGER_FILE, "utf8");
  var parsed = JSON.parse(raw);
  if (parsed && typeof parsed.codes === "object") ledger = parsed;
} catch (e) { /* 账本不存在或损坏时从空开始 */ }
function saveLedger() {
  try { fs.writeFileSync(LEDGER_FILE, JSON.stringify(ledger, null, 2)); } catch (e) {}
}

var ADMIN = process.env.QIPAI_ADMIN || "";
var PORT = parseInt(process.env.PORT || "3000", 10);

function todayYmd() {
  var d = new Date();
  function p(n) { return (n < 10 ? "0" : "") + n; }
  return "" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate());
}

function codeIssue(p) {
  var text = JSON.stringify({ v: 2, t: p.t, d: p.d || "", e: p.e || "", u: p.u, c: p.c, s: p.s });
  var cipher = codeRc4(codeUtf8Encode(CODE_KEY), codeUtf8Encode(text));
  var body = codeBase32Encode(cipher) + codeSignature(cipher);
  var groups = [];
  for (var i = 0; i < body.length; i += 4) groups.push(body.slice(i, i + 4));
  return "QP2-" + groups.join("-");
}

function handleRedeem(body) {
  var parsed = qpParseCode(body && body.code);
  if (!parsed) return { ok: false, reason: "兑换码无效" };
  if (parsed.e && todayYmd() > parsed.e) return { ok: false, reason: "兑换码已过期" };
  if (parsed.t === "b" && parsed.d !== body.device) return { ok: false, reason: "这张卡密不属于本设备" };
  var key = qpCodeKey(body.code);
  if (!key) return { ok: false, reason: "兑换码无效" };
  var limit = parsed.t === "b" ? 1 : parsed.u;
  var entry = ledger.codes[key];
  if (!entry) {
    entry = ledger.codes[key] = { used: 0, limit: limit, coins: parsed.c, type: parsed.t, device: parsed.d, expiry: parsed.e };
  }
  if (entry.used >= entry.limit) return { ok: false, reason: "这张卡密已经用过了" };
  entry.used++;
  saveLedger();
  return { ok: true, coins: parsed.c };
}

function handleIssue(body) {
  if (!ADMIN) return { status: 503, body: { ok: false, error: "管理口令未配置（环境变量 QIPAI_ADMIN）" } };
  if (!body || body.admin !== ADMIN) return { status: 403, body: { ok: false, error: "口令错误" } };
  var coins = parseInt(body.coins, 10);
  if (!coins || coins <= 0) return { status: 400, body: { ok: false, error: "coins 须为正整数" } };
  var type = body.type === "b" ? "b" : "g";
  var times = parseInt(body.times, 10);
  if (!times || times < 1) times = 1;
  if (type === "b") times = 1;
  var expiry = (typeof body.expiry === "string" && /^\d{8}$/.test(body.expiry)) ? body.expiry : "";
  var device = (typeof body.device === "string") ? body.device.toUpperCase() : "";
  if (type === "b" && !device) return { status: 400, body: { ok: false, error: "绑定码需要 device" } };
  var salt = (typeof body.salt === "string") ? body.salt.toUpperCase() : "";
  if (!/^[A-Z2-7]{6}$/.test(salt)) {
    salt = "";
    for (var i = 0; i < 6; i++) salt += CODE_B32.charAt(Math.floor(Math.random() * CODE_B32.length));
  }
  var code = codeIssue({ t: type, d: device, e: expiry, u: times, c: coins, s: salt });
  return { status: 200, body: { ok: true, code: code } };
}

function readBody(req) {
  return new Promise(function (resolve) {
    var chunks = [];
    req.on("data", function (c) { chunks.push(c); });
    req.on("end", function () {
      var text = Buffer.concat(chunks).toString("utf8");
      if (!text) return resolve({});
      try { resolve(JSON.parse(text)); } catch (e) { resolve(null); }
    });
    req.on("error", function () { resolve(null); });
  });
}

function sendJson(res, status, obj) {
  var payload = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(payload);
}

var server = http.createServer(function (req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    });
    return res.end();
  }
  var url = (req.url || "/").split("?")[0];
  if (req.method === "GET" && url === "/health") return sendJson(res, 200, { ok: true });
  if (req.method === "POST" && (url === "/api/redeem" || url === "/api/issue")) {
    return readBody(req).then(function (body) {
      if (body === null) return sendJson(res, 400, { ok: false, reason: "兑换码无效" });
      if (url === "/api/redeem") {
        var r = handleRedeem(body);
        return sendJson(res, 200, r);
      }
      var out = handleIssue(body);
      return sendJson(res, out.status, out.body);
    });
  }
  return sendJson(res, 404, { ok: false, error: "not found" });
});

server.listen(PORT, "0.0.0.0", function () {
  console.log("qipai-api listening on " + PORT + " (admin " + (ADMIN ? "已配置" : "未配置") + ")");
});
