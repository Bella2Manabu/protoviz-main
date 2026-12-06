// パケットを「フィールドの並び」として組み立て、実際のバイト列・チェックサムを計算するユーティリティ
'use strict';

// グローバル名前空間の初期化と、トピック登録用レジストリ（※エンジン連携に必須の部分）
const PV = (window.PV = window.PV || {});
PV.protocols = [];
PV.register = (topicData) => PV.protocols.push(topicData);

/* ---------- 基本エンコード関数群（ネットワーク専用） ---------- */
const bytesToHex = (byteArray) =>
  byteArray.map((byte) => byte.toString(16).padStart(2, '0')).join(' ');

const numberToBigEndian = (num, byteSize) => {
  const result = [];
  for (let i = byteSize - 1; i >= 0; i--) {
    result.push(Number((BigInt(num) >> BigInt(8 * i)) & 255n));
  }
  return result;
};

const stringToAsciiBytes = (str) => [...new TextEncoder().encode(str)];
const parseIpv4 = (ipStr) => ipStr.split('.').map(Number);

function parseIpv6(ipStr) {
  const [headPart, tailPart] = ipStr.includes('::') ? ipStr.split('::') : [ipStr, null];
  const headGroups = headPart ? headPart.split(':') : [];
  const tailGroups = tailPart ? tailPart.split(':') : [];
  const fullGroups =
    tailPart === null
      ? headGroups
      : [...headGroups, ...Array(8 - headGroups.length - tailGroups.length).fill('0'), ...tailGroups];
  return fullGroups.flatMap((group) => numberToBigEndian(parseInt(group || '0', 16), 2));
}

const parseMacAddress = (macStr) => macStr.split(':').map((hexPair) => parseInt(hexPair, 16));

// FNV-1aハッシュ（決定的な擬似乱数のシード生成用）
function fnv1aHash(str) {
  let hash = 2166136261 >>> 0;
  for (const char of str) {
    hash = Math.imul(hash ^ char.codePointAt(0), 16777619) >>> 0;
  }
  return hash || 1;
}

// 暗号文・乱数など「それらしいバイト列」を決定的に生成（同じseedなら毎回同じ結果）
const generateDeterministicBytes = (seed, length) => {
  let state = fnv1aHash(String(seed));
  const result = [];
  for (let i = 0; i < length; i++) {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    result.push(state & 255);
  }
  return result;
};

// インターネットチェックサム（16ビット1の補数和）の計算
function calculateInternetChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    sum += (bytes[i] << 8) + (bytes[i + 1] ?? 0);
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return ~sum & 0xffff;
}

Object.assign(PV, {
  hex: bytesToHex,
  be: numberToBigEndian,
  ascii: stringToAsciiBytes,
  ip4: parseIpv4,
  ip6: parseIpv6,
  mac: parseMacAddress,
  rand: generateDeterministicBytes,
});

/* ---------- パケットビルダークラス（ネットワーク専用） ---------- */
class PacketBuilder {
  constructor(summary, options = {}) {
    this.summary = summary;
    this.note = options.note; // インスペクター上部に表示する補足文
    this.layers = [];
  }

  // プロトコル層（L2/L3/L4など）の追加
  layer(name, options = {}) {
    this.currentLayer = {
      name,
      fields: [],
      decoded: !!options.decoded, // trueの場合は復号・デコード済みデータとして扱う
      meta: options.meta || {},
      note: options.note,
    };
    this.layers.push(this.currentLayer);
    return this;
  }

  // フィールド項目の追加
  f(name, bytes, value, desc, options = {}) {
    this.currentLayer.fields.push({
      name,
      bytes: [...bytes],
      value: value ?? (bytes.length ? bytesToHex(bytes) : ''),
      desc,
      depth: options.depth || 0,
      calc: options.calc, // done()時に動計算する関数
      pass: options.pass || 1,
    });
    return this;
  }

  u8(name, val, displayVal, desc, opts) {
    return this.f(name, numberToBigEndian(val, 1), displayVal ?? String(val), desc, opts);
  }
  u16(name, val, displayVal, desc, opts) {
    return this.f(name, numberToBigEndian(val, 2), displayVal ?? String(val), desc, opts);
  }
  u32(name, val, displayVal, desc, opts) {
    return this.f(name, numberToBigEndian(val, 4), displayVal ?? String(val), desc, opts);
  }
  str(name, text, desc, opts) {
    return this.f(name, stringToAsciiBytes(text), JSON.stringify(text), desc, opts);
  }
  blob(name, seed, len, displayVal, desc, opts) {
    return this.f(name, generateDeterministicBytes(seed, len), displayVal ?? `(${len} バイト)`, desc, opts);
  }

  // 長さフィールド（done時に後計算）
  lenField(name, byteSize, desc, { from = 'layer', adj = 0, unit = 1 } = {}) {
    return this.f(name, Array(byteSize).fill(0), '', desc, {
      calc: (context) => {
        const length = (from === 'layer' ? context.layerLen() : context.lenFrom()) + adj;
        return {
          bytes: numberToBigEndian(length / unit, byteSize),
          value: `${length / unit}` + (unit === 1 ? ' バイト' : ''),
        };
      },
    });
  }

  // 2パスで長さやチェックサムを確定計算
  done() {
    for (const pass of [1, 2]) {
      this.layers.forEach((layer, layerIndex) =>
        layer.fields.forEach((field) => {
          if (field.calc && field.pass === pass) {
            const calculated = field.calc(this.createContext(layerIndex));
            field.bytes = calculated.bytes;
            field.value = calculated.value;
          }
        })
      );
    }
    return this;
  }

  createContext(layerIndex) {
    const self = this;
    const currentLayer = this.layers[layerIndex];
    const getLayerBytes = (idx) => self.layers[idx].fields.flatMap((field) => field.bytes);
    const getBytesFromLayer = (startIdx) => {
      const collected = [];
      for (
        let j = startIdx;
        j < self.layers.length && self.layers[j].decoded === self.layers[startIdx].decoded;
        j++
      ) {
        collected.push(...getLayerBytes(j));
      }
      return collected;
    };

    return {
      layer: currentLayer,
      li: layerIndex,
      layerLen: () => getLayerBytes(layerIndex).length,
      lenFrom: () => getBytesFromLayer(layerIndex).length,
      bytesOf: getLayerBytes,
      from: () => getBytesFromLayer(layerIndex),
      ip: () => {
        for (let j = layerIndex - 1; j >= 0; j--) {
          if (self.layers[j].meta.ip) return self.layers[j].meta;
        }
        return null;
      },
    };
  }

  wire() {
    return this.layers.filter((layer) => !layer.decoded);
  }
}

PV.pkt = (summary, options) => new PacketBuilder(summary, options);

/* ---------- よく使うネットワークヘッダ定義（汎用化時は削除対象） ---------- */
const ETHER_TYPES = { 0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x8035: 'RARP' };
const IP_PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 50: 'ESP', 58: 'ICMPv6' };

function calculatePseudoHeaderChecksum(context, protocolNumber) {
  const ipMeta = context.ip();
  const payloadBytes = context.from();
  if (!ipMeta) return calculateInternetChecksum(payloadBytes);

  const pseudoHeader =
    ipMeta.ip === 4
      ? [...parseIpv4(ipMeta.src), ...parseIpv4(ipMeta.dst), 0, protocolNumber, ...numberToBigEndian(payloadBytes.length, 2)]
      : [...parseIpv6(ipMeta.src), ...parseIpv6(ipMeta.dst), ...numberToBigEndian(payloadBytes.length, 4), 0, 0, 0, protocolNumber];

  return calculateInternetChecksum([...pseudoHeader, ...payloadBytes]);
}

const createChecksumFieldOption = (protocolNumber) => ({
  pass: 2,
  calc: (context) => {
    const checksumVal = calculatePseudoHeaderChecksum(context, protocolNumber) || 0xffff;
    return {
      bytes: numberToBigEndian(checksumVal, 2),
      value: '0x' + checksumVal.toString(16).padStart(4, '0') + ' (正しい値)',
    };
  },
});

PV.h = {
  eth(pkt, { src, dst, type, dstName, srcName }) {
    return pkt
      .layer('Ethernet', { meta: { basic: true } })
      .f('宛先 MAC', parseMacAddress(dst), dst + (dstName ? ` (${dstName})` : ''), '次に受け取る機器の MAC アドレス')
      .f('送信元 MAC', parseMacAddress(src), src + (srcName ? ` (${srcName})` : ''))
      .u16('EtherType', type, `0x${type.toString(16).padStart(4, '0')} (${ETHER_TYPES[type] || '?'})`, '中身のプロトコル');
  },
  // （ipv4 / ipv6 / udp / tcp / ASN.1 DER エンコーダはネットワーク専用のため省略）
};

// 1. ノード間の移動イベント（パケット送信・データ受け渡し）
PV.ev = (from, to, color, label, packet, opts = {}) => ({
  kind: 'pkt',
  from,
  to,
  color,
  label,
  packet: packet && packet.done(),
  ...opts,
});

// 2. ノード内部での処理イベント（判断・承認・計算など）
PV.local = (node, label, text, opts = {}) => ({
  kind: 'local',
  from: node,
  to: node,
  color: 'gray',
  label,
  text,
  ...opts,
});


