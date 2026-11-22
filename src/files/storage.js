"use strict";

const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");

const { FILES } = require("../config");
const { createS3 } = require("./s3");

function createDisk(root) {
  const full = (key) => path.join(root, ...key.split("/"));

  async function put(key, file) {
    const target = full(key);
    await fsp.mkdir(path.dirname(target), { recursive: true, mode: 0o750 });
    try {
      await fsp.rename(file, target);
    } catch (e) {
      if (e.code !== "EXDEV") throw e;
      await fsp.copyFile(file, target);
      await fsp.unlink(file).catch(() => {});
    }
  }

  async function read(key, from, to) {
    const target = full(key);
    try {
      await fsp.access(target);
    } catch (_) {
      return null;
    }
    return from != null ? fs.createReadStream(target, { start: from, end: to }) : fs.createReadStream(target);
  }

  async function size(key) {
    try {
      return (await fsp.stat(full(key))).size;
    } catch (_) {
      return null;
    }
  }

  async function remove(key) {
    await fsp.unlink(full(key)).catch((e) => {
      if (e.code !== "ENOENT") throw e;
    });
  }

  return { put, read, size, remove };
}

const backends = { disk: createDisk(path.join(FILES.dir, "store")) };
if (FILES.s3.endpoint) backends.s3 = createS3(FILES.s3);

function primaryName() {
  return FILES.backend;
}

function backend(name) {
  const b = backends[name];
  if (!b) throw new Error(`Brak magazynu plików: ${name}`);
  return b;
}

async function store(key, file, size) {
  const name = primaryName();
  await backend(name).put(key, file, size);
  return name;
}

async function readAny(key) {
  const order = [primaryName(), ...Object.keys(backends).filter((n) => n !== primaryName())];
  for (const name of order) {
    const stream = await backends[name].read(key).catch(() => null);
    if (stream) return stream;
  }
  return null;
}

async function removeEverywhere(key) {
  for (const b of Object.values(backends)) await b.remove(key).catch(() => {});
}

module.exports = {
  backend,
  primaryName,
  store,
  readAny,
  removeEverywhere,
  partialDir: path.join(FILES.dir, "partial"),
  tempDir: path.join(FILES.dir, "tmp"),
};
