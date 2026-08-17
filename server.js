#!/usr/bin/env node
/**
 * ANTENA DO JÉFTE — server.js
 * ------------------------------------------------------------------
 * Node puro (http, https, tls, url — nada de npm install). Roda só em
 * 127.0.0.1 e existe pra resolver o bloqueio de CORS que o navegador
 * impõe quando o jarvis.html (aberto direto do disco) tenta buscar
 * agenda, notícias e e-mails.
 *
 * Rotas:
 *   GET  /proxy?url=...   -> busca a URL (allowlist: calendar.google.com,
 *                            news.google.com, *.google.com pra redirects)
 *                            e devolve com CORS liberado.
 *   POST /emails          -> {host, usuario, senhaApp, quantidade} conecta
 *                            via IMAP (TLS puro) e devolve os e-mails.
 *   GET  /health           -> checagem simples.
 *
 * Uso: node server.js   (deixa o terminal aberto)
 * ------------------------------------------------------------------
 */
"use strict";

const http = require("http");
const https = require("https");
const tls = require("tls");
const { URL } = require("url");

const PORT = 4242;
const HOST = "127.0.0.1";

const PROXY_ALLOWLIST = ["calendar.google.com", "news.google.com"];
const IMAP_ALLOWLIST = [
  "imap.gmail.com",
  "imap.mail.yahoo.com",
  "outlook.office365.com",
  "imap.uol.com.br",
  "imap.terra.com.br"
];

const BROWSER_HEADERS = {
  "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Accept": "*/*"
};

/* ================= util ================= */

function log(){
  const args = Array.prototype.slice.call(arguments);
  console.log.apply(console, ["[" + new Date().toISOString() + "]"].concat(args));
}

// nunca deixa senha/link secreto inteiro cair no terminal
function maskSecret(s){
  if(!s) return s;
  s = String(s);
  if(s.length <= 4) return "****";
  return s.slice(0, 2) + "…" + s.slice(-2) + " (" + s.length + " chars)";
}

function setCors(res){
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Max-Age", "86400");
}

function sendJson(res, status, obj){
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body)
  });
  res.end(body);
}

function readRequestBody(req, maxBytes){
  return new Promise(function(resolve, reject){
    const chunks = [];
    let size = 0;
    req.on("data", function(c){
      size += c.length;
      if(size > maxBytes){
        reject(new Error("body_too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", function(){ resolve(Buffer.concat(chunks)); });
    req.on("error", reject);
  });
}

function withTimeout(promise, ms, message){
  let timer;
  const timeout = new Promise(function(_, reject){
    timer = setTimeout(function(){ reject(new Error(message || "timeout")); }, ms);
  });
  return Promise.race([promise, timeout]).finally(function(){ clearTimeout(timer); });
}

/* ================= PROXY (agenda + notícias) ================= */

function isAllowedProxyHost(hostname){
  if(PROXY_ALLOWLIST.indexOf(hostname) !== -1) return true;
  // o Google às vezes redireciona o .ics/.rss para outro subdomínio dele mesmo
  if(/\.google\.com$/i.test(hostname)) return true;
  return false;
}

function fetchWithRedirects(targetUrl, redirectsLeft, callback){
  if(targetUrl.protocol !== "https:"){
    callback(new Error("Só HTTPS é permitido."));
    return;
  }
  if(!isAllowedProxyHost(targetUrl.hostname)){
    callback(new Error("Domínio não permitido: " + targetUrl.hostname));
    return;
  }
  const req = https.get(targetUrl, { headers: BROWSER_HEADERS, timeout: 15000 }, function(upstream){
    const status = upstream.statusCode;
    if([301, 302, 303, 307, 308].indexOf(status) !== -1 && upstream.headers.location){
      upstream.resume();
      if(redirectsLeft <= 0){ callback(new Error("Redirecionamentos demais.")); return; }
      let nextUrl;
      try{ nextUrl = new URL(upstream.headers.location, targetUrl); }
      catch(e){ callback(new Error("Redirecionamento inválido.")); return; }
      fetchWithRedirects(nextUrl, redirectsLeft - 1, callback);
      return;
    }
    const chunks = [];
    upstream.on("data", function(c){ chunks.push(c); });
    upstream.on("end", function(){
      callback(null, {
        statusCode: status,
        contentType: upstream.headers["content-type"] || "text/plain; charset=utf-8",
        body: Buffer.concat(chunks)
      });
    });
    upstream.on("error", callback);
  });
  req.on("timeout", function(){ req.destroy(new Error("Tempo esgotado buscando a URL.")); });
  req.on("error", callback);
}

function handleProxy(parsedUrl, res){
  const target = parsedUrl.searchParams.get("url");
  if(!target){ sendJson(res, 400, { error: "Parâmetro url ausente." }); return; }
  let targetUrl;
  try{ targetUrl = new URL(target); }
  catch(e){ sendJson(res, 400, { error: "URL inválida." }); return; }

  if(!isAllowedProxyHost(targetUrl.hostname)){
    log("Proxy bloqueado (fora da allowlist):", targetUrl.hostname);
    sendJson(res, 403, { error: "Domínio não permitido: " + targetUrl.hostname });
    return;
  }

  fetchWithRedirects(targetUrl, 3, function(err, result){
    if(err){
      log("Erro no proxy pra", targetUrl.hostname, ":", err.message);
      sendJson(res, 502, { error: "Falha ao buscar a URL de origem (" + err.message + ")." });
      return;
    }
    res.writeHead(result.statusCode, { "Content-Type": result.contentType });
    res.end(result.body);
  });
}

/* ================= IMAP mínimo (módulo e-mails) ================= */

// Leitor de respostas IMAP, ciente de literais {n} (que podem conter CRLF
// no meio, então não dá pra simplesmente separar por linha).
function tokenizeImap(buffer){
  const tokens = [];
  let pos = 0;
  while(true){
    const idx = buffer.indexOf("\r\n", pos);
    if(idx === -1){
      return { tokens: tokens, remainder: buffer.slice(pos) };
    }
    const lineBuf = buffer.slice(pos, idx);
    const lineStr = lineBuf.toString("binary");
    const litMatch = lineStr.match(/\{(\d+)\}$/);
    if(litMatch){
      const n = parseInt(litMatch[1], 10);
      const literalStart = idx + 2;
      const literalEnd = literalStart + n;
      if(buffer.length < literalEnd){
        return { tokens: tokens, remainder: buffer.slice(pos) };
      }
      tokens.push({ type: "line", text: lineStr });
      tokens.push({ type: "literal", size: n, data: buffer.slice(literalStart, literalEnd) });
      pos = literalEnd;
      continue;
    }
    tokens.push({ type: "line", text: lineStr });
    pos = idx + 2;
  }
}

function makeImapReader(socket){
  let buffer = Buffer.alloc(0);
  const queue = [];
  let notify = null;
  let closed = false;
  let closeErr = null;

  socket.on("data", function(chunk){
    buffer = Buffer.concat([buffer, chunk]);
    const parsed = tokenizeImap(buffer);
    buffer = parsed.remainder;
    if(parsed.tokens.length){
      queue.push.apply(queue, parsed.tokens);
      if(notify){ const n = notify; notify = null; n(); }
    }
  });
  socket.on("error", function(e){ closed = true; closeErr = e; if(notify){ const n = notify; notify = null; n(); } });
  socket.on("close", function(){ closed = true; if(notify){ const n = notify; notify = null; n(); } });

  async function nextToken(){
    while(queue.length === 0){
      if(closed) throw (closeErr || new Error("Conexão IMAP encerrada inesperadamente."));
      await new Promise(function(r){ notify = r; });
    }
    return queue.shift();
  }

  async function readUntilTag(tag){
    const collected = [];
    while(true){
      const tok = await nextToken();
      collected.push(tok);
      if(tok.type === "line" && tok.text.indexOf(tag + " ") === 0){
        return collected;
      }
    }
  }

  return { readUntilTag: readUntilTag };
}

function imapQuote(s){
  return '"' + String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

function lastLineText(tokens){
  for(let i = tokens.length - 1; i >= 0; i--){
    if(tokens[i].type === "line") return tokens[i].text;
  }
  return "";
}

function imapConnect(host, port){
  return new Promise(function(resolve, reject){
    const socket = tls.connect({ host: host, port: port, servername: host }, function(){ resolve(socket); });
    socket.once("error", reject);
  });
}

function parseFetchTokens(tokens){
  const messages = [];
  let current = null;
  for(let i = 0; i < tokens.length; i++){
    const tok = tokens[i];
    if(tok.type === "line"){
      const startMatch = tok.text.match(/^\*\s+(\d+)\s+FETCH\s+\(/i);
      if(startMatch){
        current = { seq: parseInt(startMatch[1], 10), uid: null, flags: [], internalDate: null, raw: null };
        const uidM = tok.text.match(/UID\s+(\d+)/i);
        if(uidM) current.uid = uidM[1];
        const flagsM = tok.text.match(/FLAGS\s+\(([^)]*)\)/i);
        if(flagsM) current.flags = flagsM[1].split(/\s+/).filter(Boolean);
        const dateM = tok.text.match(/INTERNALDATE\s+"([^"]+)"/i);
        if(dateM) current.internalDate = dateM[1];
        messages.push(current);
        continue;
      }
    }
    if(tok.type === "literal" && current && current.raw === null){
      current.raw = tok.data;
    }
  }
  return messages;
}

/* ---- decodificação MIME (headers + corpo) ---- */

function normalizeCharset(charset){
  const c = String(charset || "utf-8").toLowerCase().trim();
  if(c === "utf-8" || c === "utf8") return "utf8";
  if(c === "iso-8859-1" || c === "latin1" || c === "windows-1252" || c === "iso8859-1") return "latin1";
  if(c === "us-ascii" || c === "ascii") return "ascii";
  return "utf8";
}

function decodeQuotedPrintableBytes(str){
  const bytes = [];
  for(let i = 0; i < str.length; i++){
    if(str[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(str.substr(i + 1, 2))){
      bytes.push(parseInt(str.substr(i + 1, 2), 16));
      i += 2;
    } else {
      bytes.push(str.charCodeAt(i) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function decodeQuotedPrintable(str, charset){
  const joined = str.replace(/=\r\n/g, "").replace(/=\n/g, "");
  return decodeQuotedPrintableBytes(joined).toString(normalizeCharset(charset));
}

function decodeMimeWords(str){
  if(!str) return "";
  return String(str).replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=(?:\s+(?==\?))?/g, function(_, charset, enc, data){
    try{
      if(enc.toUpperCase() === "B"){
        const clean = data.replace(/[^A-Za-z0-9+/=]/g, "");
        return Buffer.from(clean, "base64").toString(normalizeCharset(charset));
      }
      const qp = data.replace(/_/g, " ");
      return decodeQuotedPrintable(qp, charset);
    }catch(e){ return data; }
  });
}

function parseHeaders(headerBlock){
  const lines = headerBlock.split(/\r\n/);
  const unfolded = [];
  for(let i = 0; i < lines.length; i++){
    const line = lines[i];
    if(/^[ \t]/.test(line) && unfolded.length){
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else if(line.trim() !== ""){
      unfolded.push(line);
    }
  }
  const headers = {};
  unfolded.forEach(function(line){
    const idx = line.indexOf(":");
    if(idx === -1) return;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    headers[name] = value;
  });
  return headers;
}

function splitMultipart(body, boundary){
  const delim = "--" + boundary;
  const parts = body.split(delim);
  const result = [];
  for(let i = 1; i < parts.length; i++){
    let part = parts[i];
    if(!part) continue;
    if(part.indexOf("--") === 0) continue; // fechamento final "--boundary--"
    part = part.replace(/^\r\n/, "");
    const headerEnd = part.indexOf("\r\n\r\n");
    if(headerEnd === -1) continue;
    const headerBlock = part.slice(0, headerEnd);
    const rawBody = part.slice(headerEnd + 4);
    result.push({ headers: parseHeaders(headerBlock), rawBody: rawBody });
  }
  return result;
}

function decodeBodyPart(part){
  const cte = (part.headers["content-transfer-encoding"] || "7bit").toLowerCase().trim();
  const ctMatch = (part.headers["content-type"] || "").match(/charset="?([^";]+)"?/i);
  const charset = ctMatch ? ctMatch[1] : "utf-8";
  let body = part.rawBody.replace(/\r\n$/, "");
  if(cte === "base64"){
    const clean = body.replace(/[^A-Za-z0-9+/=]/g, "");
    try{ return Buffer.from(clean, "base64").toString(normalizeCharset(charset)); }
    catch(e){ return ""; }
  }
  if(cte === "quoted-printable"){
    return decodeQuotedPrintable(body, charset);
  }
  try{ return Buffer.from(body, "binary").toString(normalizeCharset(charset)); }
  catch(e){ return body; }
}

function stripHtml(html){
  let text = html;
  text = text.replace(/<style[\s\S]*?<\/style>/gi, " ");
  text = text.replace(/<script[\s\S]*?<\/script>/gi, " ");
  text = text.replace(/<br\s*\/?>/gi, "\n");
  text = text.replace(/<\/p>/gi, "\n");
  text = text.replace(/<[^>]+>/g, " ");
  text = text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
  text = text.replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
  return text;
}

function extractPlainText(headers, bodyBlock){
  const contentType = (headers["content-type"] || "text/plain").toLowerCase();
  if(/multipart\//.test(contentType)){
    const boundaryMatch = (headers["content-type"] || "").match(/boundary="?([^";]+)"?/i);
    if(!boundaryMatch) return "";
    const parts = splitMultipart(bodyBlock, boundaryMatch[1]);
    let plainPart = null, htmlPart = null, nestedMultipart = null;
    parts.forEach(function(p){
      const pct = (p.headers["content-type"] || "").toLowerCase();
      if(!plainPart && /text\/plain/.test(pct)) plainPart = p;
      else if(!htmlPart && /text\/html/.test(pct)) htmlPart = p;
      else if(!nestedMultipart && /multipart\//.test(pct)) nestedMultipart = p;
    });
    if(plainPart) return decodeBodyPart(plainPart);
    if(htmlPart) return stripHtml(decodeBodyPart(htmlPart));
    if(nestedMultipart){
      const bm2 = (nestedMultipart.headers["content-type"] || "").match(/boundary="?([^";]+)"?/i);
      if(bm2) return extractPlainText(nestedMultipart.headers, nestedMultipart.rawBody);
    }
    return "";
  }
  if(/text\/html/.test(contentType)){
    return stripHtml(decodeBodyPart({ headers: headers, rawBody: bodyBlock }));
  }
  return decodeBodyPart({ headers: headers, rawBody: bodyBlock });
}

function parseRawMessage(raw){
  const text = raw.toString("binary");
  const headerEnd = text.indexOf("\r\n\r\n");
  const headerBlock = headerEnd === -1 ? text : text.slice(0, headerEnd);
  const bodyBlock = headerEnd === -1 ? "" : text.slice(headerEnd + 4);
  const headers = parseHeaders(headerBlock);
  let plainText = "";
  try{ plainText = extractPlainText(headers, bodyBlock); }catch(e){ plainText = ""; }
  return {
    from: decodeMimeWords(headers["from"] || ""),
    subject: decodeMimeWords(headers["subject"] || "(sem assunto)"),
    date: headers["date"] || "",
    messageId: (headers["message-id"] || "").trim(),
    snippet: plainText.replace(/\s+/g, " ").trim().slice(0, 500)
  };
}

/* ---- orquestração da busca de uma conta ---- */

async function fetchAccountEmailsRaw(opts){
  const host = opts.host, port = opts.port || 993;
  const usuario = opts.usuario, senhaApp = opts.senhaApp;
  const quantidade = Math.max(1, Math.min(parseInt(opts.quantidade, 10) || 20, 50));

  const socket = await imapConnect(host, port);
  const reader = makeImapReader(socket);
  try{
    await reader.readUntilTag("*"); // saudação inicial "* OK ..."

    socket.write("A1 LOGIN " + imapQuote(usuario) + " " + imapQuote(senhaApp) + "\r\n");
    const loginTok = await reader.readUntilTag("A1");
    if(!/^A1 OK/i.test(lastLineText(loginTok))){
      throw new Error("login_failed");
    }

    socket.write("A2 EXAMINE INBOX\r\n");
    const examTok = await reader.readUntilTag("A2");
    if(!/^A2 OK/i.test(lastLineText(examTok))){
      throw new Error("examine_failed");
    }
    let exists = 0;
    examTok.forEach(function(t){
      if(t.type === "line"){
        const m = t.text.match(/^\*\s+(\d+)\s+EXISTS/i);
        if(m) exists = parseInt(m[1], 10);
      }
    });

    let messages = [];
    if(exists > 0){
      const start = Math.max(1, exists - quantidade + 1);
      socket.write("A3 FETCH " + start + ":" + exists + " (UID FLAGS INTERNALDATE BODY.PEEK[]<0.20000>)\r\n");
      const fetchTok = await reader.readUntilTag("A3");
      if(!/^A3 OK/i.test(lastLineText(fetchTok))){
        throw new Error("fetch_failed");
      }
      const rawMessages = parseFetchTokens(fetchTok);
      messages = rawMessages.map(function(m){
        if(!m.raw) return null;
        try{
          const parsed = parseRawMessage(m.raw);
          return {
            id: parsed.messageId || (host + "-" + m.uid),
            remetente: parsed.from,
            assunto: parsed.subject,
            data: parsed.date,
            trecho: parsed.snippet,
            lido: m.flags.indexOf("\\Seen") !== -1
          };
        }catch(e){ return null; }
      }).filter(Boolean).reverse();
    }

    try{
      socket.write("A4 LOGOUT\r\n");
      await reader.readUntilTag("A4");
    }catch(e){ /* ignora - vamos fechar de qualquer forma */ }

    return messages;
  } finally {
    try{ socket.end(); }catch(e){}
    try{ socket.destroy(); }catch(e){}
  }
}

function friendlyImapError(msg){
  if(/login_failed/i.test(msg)){
    return "Senha de app inválida ou verificação em 2 etapas desativada — refaça em myaccount.google.com/apppasswords.";
  }
  if(/timeout/i.test(msg)){
    return "O provedor de e-mail demorou demais pra responder. Tenta de novo.";
  }
  return "Não consegui buscar os e-mails (" + msg + ").";
}

async function handleEmails(req, res){
  let body;
  try{
    const buf = await readRequestBody(req, 10 * 1024);
    body = JSON.parse(buf.toString("utf8"));
  }catch(e){
    sendJson(res, 400, { error: "JSON inválido no corpo da requisição." });
    return;
  }

  const host = String(body.host || "").toLowerCase().trim();
  const usuario = String(body.usuario || "").trim();
  const senhaApp = String(body.senhaApp || "");
  const quantidade = body.quantidade || 20;

  if(IMAP_ALLOWLIST.indexOf(host) === -1){
    log("IMAP bloqueado (fora da allowlist):", host);
    sendJson(res, 403, { error: "Provedor de e-mail não permitido: " + host });
    return;
  }
  if(!usuario || !senhaApp){
    sendJson(res, 400, { error: "Usuário e senha de app são obrigatórios." });
    return;
  }

  log("Buscando e-mails —", usuario, "@", host, "· senha:", maskSecret(senhaApp));

  try{
    const emails = await withTimeout(
      fetchAccountEmailsRaw({ host: host, port: 993, usuario: usuario, senhaApp: senhaApp, quantidade: quantidade }),
      25000,
      "timeout"
    );
    log("OK —", emails.length, "e-mails pra", usuario);
    sendJson(res, 200, { emails: emails });
  }catch(err){
    log("Erro IMAP pra", usuario, ":", err.message);
    sendJson(res, 502, { error: friendlyImapError(err.message) });
  }
}

/* ================= servidor HTTP ================= */

const server = http.createServer(function(req, res){
  setCors(res);

  if(req.method === "OPTIONS"){
    res.writeHead(204);
    res.end();
    return;
  }

  let parsedUrl;
  try{ parsedUrl = new URL(req.url, "http://" + HOST + ":" + PORT); }
  catch(e){ sendJson(res, 400, { error: "URL inválida." }); return; }

  if(req.method === "GET" && parsedUrl.pathname === "/health"){
    sendJson(res, 200, { ok: true, message: "Antena do Jéfte online." });
    return;
  }

  if(req.method === "GET" && parsedUrl.pathname === "/proxy"){
    handleProxy(parsedUrl, res);
    return;
  }

  if(req.method === "POST" && parsedUrl.pathname === "/emails"){
    handleEmails(req, res).catch(function(e){
      log("Erro inesperado em /emails:", e.message);
      if(!res.headersSent) sendJson(res, 500, { error: "Erro interno na antena." });
    });
    return;
  }

  sendJson(res, 404, { error: "Rota não encontrada." });
});

server.on("error", function(err){
  if(err.code === "EADDRINUSE"){
    console.error("");
    console.error("❌ A porta " + PORT + " já está em uso.");
    console.error("   Feche o que estiver usando essa porta (outra antena aberta, talvez?) e roda 'node server.js' de novo.");
    console.error("");
  } else {
    console.error("❌ Erro ao iniciar a antena:", err.message);
  }
  process.exit(1);
});

if(require.main === module){
  server.listen(PORT, HOST, function(){
    console.log("");
    console.log("⚡ ANTENA DO JÉFTE ONLINE — porta " + PORT + ". Pode abrir o jarvis.html.");
    console.log("   Deixe este terminal aberto enquanto for usar agenda, e-mails e notícias.");
    console.log("   (Ctrl+C aqui desliga a antena — o Jéfte continua funcionando sem ela, só esses painéis ficam offline.)");
    console.log("");
  });
}

// exports só usados pelos testes automatizados — não afeta `node server.js`
module.exports = {
  server: server,
  fetchAccountEmailsRaw: fetchAccountEmailsRaw,
  parseRawMessage: parseRawMessage,
  decodeMimeWords: decodeMimeWords,
  tokenizeImap: tokenizeImap,
  isAllowedProxyHost: isAllowedProxyHost
};
