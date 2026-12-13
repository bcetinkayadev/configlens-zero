import { emptyConfig, type NormalizedConfig } from '../core/schema';
import { addGenericSecrets, addresses, makeRule, normalizeAction, ports, zoneFrom } from './helpers';
interface MiniXmlNode { tagName: string; ownText: string; children: MiniXmlNode[]; textContent: string }
type XmlNodeLike = Element | MiniXmlNode;
function decodeXml(value: string): string { return value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&'); }
function parseMiniXml(raw: string): MiniXmlNode {
  const root: MiniXmlNode = { tagName: '#document', ownText: '', children: [], textContent: '' }; const stack = [root];
  const tokens = raw.match(/<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<![^>]*>|<[^>]+>|[^<]+/g) ?? [];
  for (const token of tokens) {
    if (token.startsWith('<!--') || token.startsWith('<?') || token.startsWith('<!')) continue;
    if (token.startsWith('</')) {
      const name = token.slice(2, -1).trim().split(/\s+/)[0].toLowerCase();
      if (stack.length === 1 || stack[stack.length - 1].tagName.toLowerCase() !== name) throw new Error(`Malformed XML closing tag: ${name}`);
      stack.pop(); continue;
    }
    if (token.startsWith('<')) {
      const body = token.slice(1, -1).trim(); const selfClosing = body.endsWith('/'); const match = body.replace(/\/$/, '').match(/^([\w:.-]+)/);
      if (!match) throw new Error('Malformed XML element name.');
      const node: MiniXmlNode = { tagName: match[1], ownText: '', children: [], textContent: '' }; stack[stack.length - 1].children.push(node);
      if (!selfClosing) stack.push(node); continue;
    }
    if (stack.length > 1) stack[stack.length - 1].ownText += decodeXml(token);
  }
  if (stack.length !== 1) throw new Error('XML document has unclosed elements.');
  const compute = (node: MiniXmlNode): string => { node.textContent = node.ownText + node.children.map(compute).join(''); return node.textContent; };
  compute(root);
  const element = root.children[0]; if (!element) throw new Error('XML document has no root element.');
  return element;
}
function childrenOf(node: XmlNodeLike): XmlNodeLike[] { return 'children' in node ? Array.from(node.children as unknown as ArrayLike<XmlNodeLike>) : []; }
function selectAll(node: XmlNodeLike, selector: string): XmlNodeLike[] {
  if ('querySelectorAll' in node && typeof node.querySelectorAll === 'function') return Array.from(node.querySelectorAll(selector));
  const parts = selector.split('>').map(x => x.trim()).filter(Boolean); let current: XmlNodeLike[] = [node];
  for (const part of parts) current = current.flatMap(parent => childrenOf(parent).filter(child => part === '*' || child.tagName.toLowerCase() === part.toLowerCase()));
  return current;
}
function selectOne(node: XmlNodeLike, selector: string): XmlNodeLike | null { return selectAll(node, selector)[0] ?? null; }
function nodeText(node: XmlNodeLike | null): string { return node?.textContent?.trim() ?? ''; }
function lineAt(raw: string, offset: number): number { return raw.slice(0, Math.max(0, offset)).split(/\r?\n/).length; }
function elementRange(raw: string, tag: string, marker?: string): { lineStart: number; lineEnd: number } {
  let offset = -1; if (marker) { const markerOffset = raw.indexOf(marker); if (markerOffset >= 0) offset = raw.lastIndexOf(`<${tag}`, markerOffset); }
  if (offset < 0) offset = raw.search(new RegExp(`<${tag}(?:\\s|>)`, 'i'));
  if (offset < 0) return { lineStart: 1, lineEnd: 1 };
  const close = raw.indexOf(`</${tag}>`, offset); return { lineStart: lineAt(raw, offset), lineEnd: close >= 0 ? lineAt(raw, close) : lineAt(raw, offset) };
}
function text(node: XmlNodeLike | null, selector: string, fallback = ''): string { return node ? nodeText(selectOne(node, selector)) || fallback : fallback; }
export function parsePfsense(raw: string): NormalizedConfig {
  const c = emptyConfig('pfsense', raw); let root: XmlNodeLike;
  if (typeof DOMParser !== 'undefined') {
    const doc = new DOMParser().parseFromString(raw, 'application/xml');
    const parseError = doc.querySelector('parsererror');
    if (parseError) { c.parseWarnings.push({ line: 1, code: 'INVALID_XML', message: parseError.textContent?.slice(0, 240) ?? 'Invalid XML document' }); addGenericSecrets(c, raw); return c; }
    root = doc.documentElement;
  } else {
    try { root = parseMiniXml(raw); }
    catch (error) { c.parseWarnings.push({ line: 1, code: 'INVALID_XML', message: error instanceof Error ? error.message : 'Invalid XML document' }); addGenericSecrets(c, raw); return c; }
  }
  c.hostname = text(root, 'system > hostname'); c.osVersion = text(root, 'system > firmware > version');
  for (const node of selectAll(root, 'interfaces > *')) {
    const name = node.tagName.toLowerCase(), ip = text(node, 'ipaddr');
    const range = elementRange(raw, name); c.interfaces.push({ name, address: ip && ip !== 'dhcp' ? `${ip}/${text(node, 'subnet', '32')}` : undefined, zone: zoneFrom(name), managementServices: [], status: 'up', ...range });
  }
  let order = 0;
  for (const node of selectAll(root, 'filter > rule')) {
    const proto = text(node, 'protocol', 'any').toLowerCase(); const src = text(node, 'source > network', text(node, 'source > address', 'any'));
    const dst = text(node, 'destination > network', text(node, 'destination > address', 'any')); const port = text(node, 'destination > port', 'all');
    const tracker = text(node, 'tracker', `pfsense-${order + 1}`); const range = elementRange(raw, 'rule', `<tracker>${tracker}</tracker>`); c.firewallRules.push(makeRule({ id: tracker, order: ++order, name: text(node, 'descr'), srcZone: zoneFrom(text(node, 'interface')), dstZone: 'unknown', srcAddresses: addresses(src), dstAddresses: addresses(dst), services: ports(port, proto === 'any' ? 'ip' : proto), action: normalizeAction(text(node, 'type')), enabled: text(node, 'disabled') !== 'yes', loggingEnabled: !!selectOne(node, 'log'), ...range }));
  }
  for (const [i, node] of selectAll(root, 'nat > rule').entries()) { const tracker = text(node, 'tracker', `nat-${i + 1}`); const range = elementRange(raw, 'rule', `<tracker>${tracker}</tracker>`); c.natRules.push({ id: tracker, type: text(node, 'target') ? 'dnat' : 'snat', externalInterface: text(node, 'interface'), externalPort: ports(text(node, 'destination > port', 'all'))[0], internalAddress: text(node, 'target'), internalPort: Number(text(node, 'local-port')) || undefined, ...range }); }
  const communities = [...selectAll(root, 'snmpd > rocommunity'), ...selectAll(root, 'snmpd > rwcommunity')];
  if (communities.length) { const range = elementRange(raw, 'snmpd'); const explicitEnable = text(root, 'snmpd > enable'); c.snmp = { enabled: explicitEnable ? /^(?:1|yes|true)$/i.test(explicitEnable) : true, version: 'v2c', communities: communities.map(nodeText), accessRestrictions: [], ...range }; }
  for (const [i, node] of [...selectAll(root, 'openvpn > openvpn-server'), ...selectAll(root, 'openvpn > openvpn-client')].entries()) { const range = elementRange(raw, node.tagName.toLowerCase()); c.vpnTunnels.push({ name: text(node, 'description', `OpenVPN-${i + 1}`), type: 'openvpn', encryption: [text(node, 'data-ciphers', text(node, 'crypto', ''))].filter(Boolean), hashes: [text(node, 'digest', '')].filter(Boolean), ...range }); }
  c.loggingAndTime.syslogConfigured = !!text(root, 'syslog > remoteserver'); c.loggingAndTime.ntpConfigured = /^(yes|true|1)$/i.test(text(root, 'ntpd > enable')); 
  addGenericSecrets(c, raw); return c;
}
