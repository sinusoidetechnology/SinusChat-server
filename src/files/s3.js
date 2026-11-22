"use strict";

const crypto = require("crypto");
const fs = require("fs");
const { Readable } = require("stream");

const UNSIGNED = "UNSIGNED-PAYLOAD";

function hmac(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function encodeKey(key) {
  return key
    .split("/")
    .map((part) => encodeURIComponent(part).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()))
    .join("/");
}

function signV4({ method, url, headers, payloadHash, amzDate, region, accessKey, secretKey }) {
  const day = amzDate.slice(0, 8);
  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = String(v).trim();
  const names = Object.keys(lower).sort();
  const query = [...url.searchParams.entries()]
    .map(([k, v]) => [encodeURIComponent(k), encodeURIComponent(v)])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  const canonical = [method, url.pathname, query, names.map((n) => `${n}:${lower[n]}\n`).join(""), names.join(";"), payloadHash].join("\n");
  const scope = `${day}/${region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac("AWS4" + secretKey, day), region), "s3"), "aws4_request");
  const signature = crypto.createHmac("sha256", key).update(toSign).digest("hex");
  return {
    ...lower,
    authorization: `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`,
  };
}

function createS3({ endpoint, region, bucket, accessKey, secretKey, pathStyle }) {
  const base = new URL(endpoint);
  const prefix = base.pathname.replace(/\/+$/, "");

  function urlFor(key) {
    if (pathStyle) return new URL(`${base.protocol}//${base.host}${prefix}/${encodeURIComponent(bucket)}/${encodeKey(key)}`);
    return new URL(`${base.protocol}//${bucket}.${base.host}${prefix}/${encodeKey(key)}`);
  }

  function signedHeaders(method, url) {
    const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, "");
    const headers = { host: url.host, "x-amz-content-sha256": UNSIGNED, "x-amz-date": amzDate };
    const out = signV4({ method, url, headers, payloadHash: UNSIGNED, amzDate, region, accessKey, secretKey });
    delete out.host;
    return out;
  }

  async function send(method, key, extra = {}, body, timeoutMs = 60_000) {
    const url = urlFor(key);
    const init = {
      method,
      headers: { ...signedHeaders(method, url), ...extra },
      signal: AbortSignal.timeout(timeoutMs),
    };
    if (body !== undefined) {
      init.body = body;
      init.duplex = "half";
    }
    return fetch(url, init);
  }

  async function put(key, file, size) {
    const res = await send("PUT", key, { "content-length": String(size), "content-type": "application/octet-stream" },
      fs.createReadStream(file), 900_000);
    await res.arrayBuffer().catch(() => {});
    if (!res.ok) throw new Error(`S3 PUT ${res.status}`);
  }

  async function read(key, from, to) {
    const range = from != null ? { range: `bytes=${from}-${to}` } : {};
    const res = await send("GET", key, range, undefined, 900_000);
    if (res.status === 404) {
      await res.arrayBuffer().catch(() => {});
      return null;
    }
    if (!res.ok || !res.body) {
      await res.arrayBuffer().catch(() => {});
      throw new Error(`S3 GET ${res.status}`);
    }
    return Readable.fromWeb(res.body);
  }

  async function size(key) {
    const res = await send("HEAD", key);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`S3 HEAD ${res.status}`);
    return Number(res.headers.get("content-length") || 0);
  }

  async function remove(key) {
    const res = await send("DELETE", key);
    await res.arrayBuffer().catch(() => {});
    if (!res.ok && res.status !== 404) throw new Error(`S3 DELETE ${res.status}`);
  }

  return { put, read, size, remove };
}

module.exports = { createS3, signV4 };
