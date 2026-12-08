/**
 * Lightweight W3C-compatible in-memory DOM for running real React 19 (`createRoot` + `act`)
 * component, hook, focus-management, and event-propagation tests in Node without external deps.
 */

function parseNthFormula(expr) {
  const clean = expr.replace(/\s+/g, '').toLowerCase();
  if (clean === 'odd') return { a: 2, b: 1 };
  if (clean === 'even') return { a: 2, b: 0 };
  if (/^[+-]?\d+$/.test(clean)) return { a: 0, b: Number(clean) };
  const m = clean.match(/^([+-]?\d*)n([+-]\d+)?$/);
  if (!m) throw new Error(`Unsupported :nth-child() formula in MiniDOM: "${expr}"`);
  const aRaw = m[1];
  const a = aRaw === '' || aRaw === '+' ? 1 : aRaw === '-' ? -1 : Number(aRaw);
  const b = m[2] ? Number(m[2]) : 0;
  return { a, b };
}

function matchesNth(index1Based, { a, b }) {
  if (a === 0) return index1Based === b;
  const diff = index1Based - b;
  if (a > 0) return diff >= 0 && diff % a === 0;
  return diff <= 0 && diff % a === 0;
}

function parseSimpleSelector(selector) {
  const parts = [];
  let rest = selector.trim();
  while (rest.length > 0) {
    if (rest.startsWith(':not(')) {
      let depth = 0;
      let i = 4;
      for (; i < rest.length; i++) {
        if (rest[i] === '(') depth++;
        else if (rest[i] === ')') {
          depth--;
          if (depth === 0) break;
        }
      }
      if (depth !== 0) {
        throw new Error(`Unclosed :not() in MiniDOM selector: "${selector}"`);
      }
      const inner = rest.slice(5, i);
      parts.push({ type: 'not', inner: parseSimpleSelector(inner) });
      rest = rest.slice(i + 1);
    } else if (rest.startsWith(':nth-child(')) {
      const end = rest.indexOf(')');
      if (end === -1) {
        throw new Error(`Unclosed :nth-child() in MiniDOM selector: "${selector}"`);
      }
      parts.push({ type: 'nth-child', formula: parseNthFormula(rest.slice(':nth-child('.length, end)) });
      rest = rest.slice(end + 1);
    } else if (rest.startsWith(':first-of-type')) {
      parts.push({ type: 'first-of-type' });
      rest = rest.slice(':first-of-type'.length);
    } else if (rest.startsWith(':first-child')) {
      parts.push({ type: 'first-child' });
      rest = rest.slice(':first-child'.length);
    } else if (rest.startsWith(':last-child')) {
      parts.push({ type: 'last-child' });
      rest = rest.slice(':last-child'.length);
    } else if (rest.startsWith(':disabled')) {
      parts.push({ type: 'disabled' });
      rest = rest.slice(':disabled'.length);
    } else if (rest.startsWith(':enabled')) {
      parts.push({ type: 'enabled' });
      rest = rest.slice(':enabled'.length);
    } else if (rest.startsWith(':checked')) {
      parts.push({ type: 'checked' });
      rest = rest.slice(':checked'.length);
    } else if (rest.startsWith(':focus')) {
      parts.push({ type: 'focus' });
      rest = rest.slice(':focus'.length);
    } else if (rest.startsWith('[')) {
      let end = -1;
      let quote = null;
      for (let i = 1; i < rest.length; i++) {
        const ch = rest[i];
        if (quote) {
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === ']') {
          end = i;
          break;
        }
      }
      if (end === -1) {
        throw new Error(`Unclosed attribute selector in MiniDOM: "${selector}"`);
      }
      const body = rest.slice(1, end);
      const eq = body.indexOf('=');
      if (eq === -1) {
        parts.push({ type: 'attr', name: body.trim().toLowerCase() });
      } else {
        let op = '=';
        let name = body.slice(0, eq).trim().toLowerCase();
        if (
          name.endsWith('*') ||
          name.endsWith('^') ||
          name.endsWith('$') ||
          name.endsWith('~') ||
          name.endsWith('|')
        ) {
          op = `${name.slice(-1)}=`;
          name = name.slice(0, -1).trim();
        }
        let rawVal = body.slice(eq + 1).trim();
        let ci = false;
        if (/\s+i$/i.test(rawVal)) {
          ci = true;
          rawVal = rawVal.replace(/\s+i$/i, '').trim();
        }
        const val = rawVal.replace(/^['"]|['"]$/g, '');
        parts.push({ type: 'attr', name, op, val, ci });
      }
      rest = rest.slice(end + 1);
    } else if (rest.startsWith('#')) {
      const m = rest.match(/^#([A-Za-z0-9_-]+)/);
      if (!m) throw new Error(`Invalid ID selector token in MiniDOM: "${rest}" (in "${selector}")`);
      parts.push({ type: 'id', val: m[1] });
      rest = rest.slice(m[0].length);
    } else if (rest.startsWith('.')) {
      const m = rest.match(/^\.([A-Za-z0-9_-]+)/);
      if (!m) throw new Error(`Invalid class selector token in MiniDOM: "${rest}" (in "${selector}")`);
      parts.push({ type: 'class', val: m[1] });
      rest = rest.slice(m[0].length);
    } else if (rest.startsWith('*')) {
      parts.push({ type: 'any' });
      rest = rest.slice(1);
    } else {
      const m = rest.match(/^([A-Za-z][A-Za-z0-9_-]*)/);
      if (!m) {
        throw new Error(`Unsupported selector token in MiniDOM: "${rest}" (in "${selector}")`);
      }
      parts.push({ type: 'tag', val: m[1].toUpperCase() });
      rest = rest.slice(m[0].length);
    }
  }
  return parts;
}

function getElementIndex(el) {
  const parent = el.parentElement;
  if (!parent) return { index: 1, total: 1 };
  const siblings = parent.children;
  return { index: siblings.indexOf(el) + 1, total: siblings.length };
}

function prevElementSibling(el) {
  let cur = el?.previousSibling ?? null;
  while (cur) {
    if (cur.nodeType === 1) return cur;
    cur = cur.previousSibling;
  }
  return null;
}

function matchesSimple(el, parts) {
  if (!el || el.nodeType !== 1) return false;
  for (const p of parts) {
    if (p.type === 'any') continue;
    if (p.type === 'tag' && el.tagName !== p.val) return false;
    if (p.type === 'id' && el.id !== p.val) return false;
    if (p.type === 'class' && !el.classList.contains(p.val)) return false;
    if (p.type === 'attr') {
      const rawActual = el.getAttribute(p.name);
      if (rawActual === null) return false;
      if (p.op) {
        const actual = p.ci ? rawActual.toLowerCase() : rawActual;
        const val = p.ci ? p.val.toLowerCase() : p.val;
        if (p.op === '=' && actual !== val) return false;
        if (p.op === '*=' && !actual.includes(val)) return false;
        if (p.op === '^=' && !actual.startsWith(val)) return false;
        if (p.op === '$=' && !actual.endsWith(val)) return false;
        if (p.op === '~=' && !actual.split(/\s+/).includes(val)) return false;
        if (p.op === '|=' && actual !== val && !actual.startsWith(`${val}-`)) return false;
      }
    }
    if (p.type === 'not' && matchesSimple(el, p.inner)) return false;
    if (p.type === 'disabled' && !el.disabled) return false;
    if (p.type === 'enabled' && el.disabled) return false;
    if (p.type === 'checked' && !el.checked) return false;
    if (p.type === 'focus' && el.ownerDocument?.activeElement !== el) return false;
    if (p.type === 'first-child') {
      const { index } = getElementIndex(el);
      if (index !== 1) return false;
    }
    if (p.type === 'last-child') {
      const { index, total } = getElementIndex(el);
      if (index !== total) return false;
    }
    if (p.type === 'nth-child') {
      const { index } = getElementIndex(el);
      if (!matchesNth(index, p.formula)) return false;
    }
    if (p.type === 'first-of-type') {
      const parent = el.parentElement;
      if (parent) {
        for (const sib of parent.childNodes) {
          if (sib.nodeType === 1 && sib.tagName === el.tagName) {
            if (sib !== el) return false;
            break;
          }
        }
      }
    }
  }
  return true;
}

function splitSelectorList(selector) {
  const groups = [];
  let buf = '';
  let bracketDepth = 0;
  let parenDepth = 0;
  let quote = null;
  for (let i = 0; i < selector.length; i++) {
    const ch = selector[i];
    if (quote) {
      buf += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      buf += ch;
    } else if (ch === '[') {
      bracketDepth += 1;
      buf += ch;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      buf += ch;
    } else if (ch === '(') {
      parenDepth += 1;
      buf += ch;
    } else if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      buf += ch;
    } else if (bracketDepth === 0 && parenDepth === 0 && ch === ',') {
      if (buf.trim()) groups.push(buf.trim());
      buf = '';
    } else {
      buf += ch;
    }
  }
  if (buf.trim()) groups.push(buf.trim());
  return groups;
}

function tokenizeSelectorGroup(group) {
  const tokens = [];
  let buf = '';
  let bracketDepth = 0;
  let parenDepth = 0;
  let quote = null;
  for (let i = 0; i < group.length; i++) {
    const ch = group[i];
    if (quote) {
      buf += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      buf += ch;
    } else if (ch === '[') {
      bracketDepth += 1;
      buf += ch;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      buf += ch;
    } else if (ch === '(') {
      parenDepth += 1;
      buf += ch;
    } else if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      buf += ch;
    } else if (bracketDepth === 0 && parenDepth === 0 && (ch === '>' || ch === '+' || ch === '~')) {
      if (buf.trim()) tokens.push(buf.trim());
      tokens.push(ch);
      buf = '';
    } else if (bracketDepth === 0 && parenDepth === 0 && /\s/.test(ch)) {
      if (buf.trim()) {
        tokens.push(buf.trim());
        buf = '';
      }
    } else {
      buf += ch;
    }
  }
  if (buf.trim()) tokens.push(buf.trim());
  return tokens;
}

function matchesSelector(el, selector) {
  const groups = splitSelectorList(selector);
  for (const group of groups) {
    // Tokenize into compound selectors and combinators ('>', '+', '~', or ' ' descendant),
    // preserving whitespace and commas inside quoted attribute selectors like [aria-label="a, b"].
    const rawTokens = tokenizeSelectorGroup(group);
    if (rawTokens.length === 1) {
      if (matchesSimple(el, parseSimpleSelector(rawTokens[0]))) return true;
      continue;
    }
    const steps = [];
    let combinator = null;
    for (const tok of rawTokens) {
      if (tok === '>' || tok === '+' || tok === '~') {
        combinator = tok;
      } else {
        steps.push({ parts: parseSimpleSelector(tok), combinator });
        combinator = ' ';
      }
    }
    const matchFrom = (node, idx) => {
      if (!node || !matchesSimple(node, steps[idx].parts)) return false;
      if (idx === 0) return true;
      const comb = steps[idx].combinator;
      if (comb === '>') {
        return matchFrom(node.parentElement, idx - 1);
      }
      if (comb === '+') {
        return matchFrom(prevElementSibling(node), idx - 1);
      }
      if (comb === '~') {
        let sib = prevElementSibling(node);
        while (sib) {
          if (matchFrom(sib, idx - 1)) return true;
          sib = prevElementSibling(sib);
        }
        return false;
      }
      let anc = node.parentElement;
      while (anc) {
        if (matchFrom(anc, idx - 1)) return true;
        anc = anc.parentElement;
      }
      return false;
    };
    if (matchFrom(el, steps.length - 1)) return true;
  }
  return false;
}

function escapeAttr(val) {
  return String(val).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

function escapeText(val) {
  return String(val).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export class MiniEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = Boolean(init.bubbles);
    this.cancelable = Boolean(init.cancelable);
    this.defaultPrevented = false;
    this.target = null;
    this.currentTarget = null;
    this.eventPhase = 0;
    this.timeStamp = Date.now();
    this._stopped = false;
    this._immediateStopped = false;
  }
  preventDefault() {
    if (this.cancelable) this.defaultPrevented = true;
  }
  stopPropagation() {
    this._stopped = true;
  }
  stopImmediatePropagation() {
    this._stopped = true;
    this._immediateStopped = true;
  }
}

export class MiniCustomEvent extends MiniEvent {
  constructor(type, init = {}) {
    super(type, init);
    this.detail = init.detail ?? null;
  }
}

export class MiniMouseEvent extends MiniEvent {
  constructor(type, init = {}) {
    super(type, { bubbles: true, cancelable: true, ...init });
    this.button = init.button ?? 0;
    this.buttons = init.buttons ?? 0;
    this.clientX = init.clientX ?? 0;
    this.clientY = init.clientY ?? 0;
    this.pageX = init.pageX ?? 0;
    this.pageY = init.pageY ?? 0;
    this.relatedTarget = init.relatedTarget ?? null;
    this.metaKey = Boolean(init.metaKey);
    this.ctrlKey = Boolean(init.ctrlKey);
    this.altKey = Boolean(init.altKey);
    this.shiftKey = Boolean(init.shiftKey);
  }
}

export class MiniKeyboardEvent extends MiniEvent {
  constructor(type, init = {}) {
    super(type, { bubbles: true, cancelable: true, ...init });
    this.key = init.key ?? '';
    this.code = init.code ?? '';
    this.shiftKey = Boolean(init.shiftKey);
    this.ctrlKey = Boolean(init.ctrlKey);
    this.altKey = Boolean(init.altKey);
    this.metaKey = Boolean(init.metaKey);
  }
}

export class MiniFocusEvent extends MiniEvent {
  constructor(type, init = {}) {
    super(type, init);
    this.relatedTarget = init.relatedTarget ?? null;
  }
}

class MiniEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, listener, options) {
    if (!listener) return;
    const capture = typeof options === 'boolean' ? options : Boolean(options?.capture);
    const once = typeof options === 'object' && options !== null ? Boolean(options.once) : false;
    const signal = typeof options === 'object' && options !== null ? options.signal : undefined;
    if (signal?.aborted) return;
    const list = this._listeners.get(type) ?? [];
    if (!list.some((item) => item.listener === listener && item.capture === capture)) {
      const entry = { listener, capture, once };
      list.push(entry);
      this._listeners.set(type, list);
      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener(
          'abort',
          () => {
            this.removeEventListener(type, listener, capture);
          },
          { once: true },
        );
      }
    }
  }
  removeEventListener(type, listener, options) {
    const capture = typeof options === 'boolean' ? options : Boolean(options?.capture);
    const list = this._listeners.get(type);
    if (!list) return;
    this._listeners.set(
      type,
      list.filter((item) => !(item.listener === listener && item.capture === capture)),
    );
  }
  _invokeListeners(event, capturePhase) {
    const list = this._listeners.get(event.type);
    if (!list || list.length === 0) return;
    for (const item of [...list]) {
      if (item.capture !== capturePhase) continue;
      if (item.once) {
        this.removeEventListener(event.type, item.listener, item.capture);
      }
      event.currentTarget = this;
      if (typeof item.listener === 'function') {
        item.listener.call(this, event);
      } else if (typeof item.listener?.handleEvent === 'function') {
        item.listener.handleEvent(event);
      }
      if (event._immediateStopped) break;
    }
  }
  dispatchEvent(event) {
    const path = [];
    let cur = this;
    while (cur) {
      path.push(cur);
      if (cur.parentNode) cur = cur.parentNode;
      else if (cur.nodeType === 9 && cur.defaultView) cur = cur.defaultView;
      else break;
    }
    event.target = this;

    // Capture phase (window -> document -> ... -> parent)
    event.eventPhase = 1;
    for (let i = path.length - 1; i >= 1; i--) {
      if (event._stopped) break;
      path[i]._invokeListeners(event, true);
    }

    // Target phase
    if (!event._stopped) {
      event.eventPhase = 2;
      this._invokeListeners(event, true);
    }
    if (!event._stopped) {
      this._invokeListeners(event, false);
    }

    // Bubble phase
    if (event.bubbles && !event._stopped) {
      event.eventPhase = 3;
      for (let i = 1; i < path.length; i++) {
        if (event._stopped) break;
        path[i]._invokeListeners(event, false);
      }
    }
    event.currentTarget = null;
    return !event.defaultPrevented;
  }
}

export class MiniNode extends MiniEventTarget {
  constructor(nodeType, nodeName, ownerDocument = null) {
    super();
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
  }
  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
  get firstChild() {
    return this.childNodes[0] ?? null;
  }
  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }
  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
  }
  get previousSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx > 0 ? this.parentNode.childNodes[idx - 1] : null;
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur.nodeType === 9) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  appendChild(child) {
    if (child.nodeType === 11) {
      for (const n of [...child.childNodes]) this.appendChild(n);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child, refNode) {
    if (!refNode) return this.appendChild(child);
    if (child.nodeType === 11) {
      for (const n of [...child.childNodes]) this.insertBefore(n, refNode);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(refNode);
    if (idx === -1) return this.appendChild(child);
    child.parentNode = this;
    this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx !== -1) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  get textContent() {
    if (this.nodeType === 3 || this.nodeType === 8) return this._data ?? '';
    return this.childNodes.map((c) => (c.nodeType === 8 ? '' : c.textContent)).join('');
  }
  set textContent(val) {
    const str = val == null ? '' : String(val);
    if (this.nodeType === 3 || this.nodeType === 8) {
      this._data = str;
      return;
    }
    for (const c of [...this.childNodes]) this.removeChild(c);
    if (str.length > 0 && this.ownerDocument) {
      this.appendChild(this.ownerDocument.createTextNode(str));
    }
  }
}

export class MiniText extends MiniNode {
  constructor(data, ownerDocument) {
    super(3, '#text', ownerDocument);
    this._data = String(data ?? '');
  }
  get data() {
    return this._data;
  }
  set data(v) {
    this._data = String(v ?? '');
  }
  get nodeValue() {
    return this._data;
  }
  set nodeValue(v) {
    this._data = String(v ?? '');
  }
}

export class MiniComment extends MiniNode {
  constructor(data, ownerDocument) {
    super(8, '#comment', ownerDocument);
    this._data = String(data ?? '');
  }
  get data() {
    return this._data;
  }
  set data(v) {
    this._data = String(v ?? '');
  }
  get nodeValue() {
    return this._data;
  }
  set nodeValue(v) {
    this._data = String(v ?? '');
  }
}

export class MiniDocumentFragment extends MiniNode {
  constructor(ownerDocument) {
    super(11, '#document-fragment', ownerDocument);
  }
}

export class MiniElement extends MiniNode {
  constructor(tagName, ownerDocument, namespaceURI = 'http://www.w3.org/1999/xhtml') {
    const isHtml = namespaceURI === 'http://www.w3.org/1999/xhtml';
    const canonical = isHtml ? tagName.toUpperCase() : tagName;
    super(1, canonical, ownerDocument);
    this.tagName = canonical;
    this.localName = tagName.toLowerCase();
    this.namespaceURI = namespaceURI;
    this._attrs = new Map();
    this._styleMap = new Map();
    this.style = new Proxy(
      {
        setProperty: (k, v) => {
          if (v === '' || v == null) this._styleMap.delete(k);
          else this._styleMap.set(k, String(v));
        },
        removeProperty: (k) => {
          this._styleMap.delete(k);
        },
        getPropertyValue: (k) => this._styleMap.get(k) ?? '',
      },
      {
        get: (target, prop) => {
          if (prop in target) return target[prop];
          if (prop === 'cssText') {
            return [...this._styleMap.entries()].map(([k, v]) => `${k}: ${v}`).join('; ');
          }
          return this._styleMap.get(String(prop)) ?? '';
        },
        set: (_target, prop, value) => {
          if (prop === 'cssText') {
            this._styleMap.clear();
            for (const part of String(value).split(';')) {
              const [k, ...rest] = part.split(':');
              if (k && rest.length) this._styleMap.set(k.trim(), rest.join(':').trim());
            }
            return true;
          }
          if (value === '' || value == null) this._styleMap.delete(String(prop));
          else this._styleMap.set(String(prop), String(value));
          return true;
        },
      },
    );
    this.dataset = new Proxy(
      {},
      {
        get: (_target, prop) => {
          const attr = `data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
          return this._attrs.get(attr);
        },
        set: (_target, prop, value) => {
          const attr = `data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
          this._attrs.set(attr, String(value));
          return true;
        },
        deleteProperty: (_target, prop) => {
          const attr = `data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
          this._attrs.delete(attr);
          return true;
        },
      },
    );
    this.classList = {
      add: (...cls) => {
        const set = new Set((this.getAttribute('class') || '').split(/\s+/).filter(Boolean));
        for (const c of cls) if (c) set.add(c);
        this.setAttribute('class', [...set].join(' '));
      },
      remove: (...cls) => {
        const set = new Set((this.getAttribute('class') || '').split(/\s+/).filter(Boolean));
        for (const c of cls) set.delete(c);
        this.setAttribute('class', [...set].join(' '));
      },
      contains: (c) => (this.getAttribute('class') || '').split(/\s+/).includes(c),
    };
  }
  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  getAttribute(name) {
    const key = name.toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }
  setAttribute(name, value) {
    this._attrs.set(name.toLowerCase(), String(value));
  }
  setAttributeNS(_ns, name, value) {
    this.setAttribute(name, value);
  }
  removeAttribute(name) {
    this._attrs.delete(name.toLowerCase());
  }
  hasAttribute(name) {
    return this._attrs.has(name.toLowerCase());
  }
  getAttributeNames() {
    return [...this._attrs.keys()];
  }
  get id() {
    return this.getAttribute('id') ?? '';
  }
  set id(v) {
    if (v === '' || v == null) this.removeAttribute('id');
    else this.setAttribute('id', v);
  }
  get className() {
    return this.getAttribute('class') ?? '';
  }
  set className(v) {
    if (v === '' || v == null) this.removeAttribute('class');
    else this.setAttribute('class', v);
  }
  get hidden() {
    return this.hasAttribute('hidden');
  }
  set hidden(v) {
    if (v) this.setAttribute('hidden', '');
    else this.removeAttribute('hidden');
  }
  get disabled() {
    return this.hasAttribute('disabled');
  }
  set disabled(v) {
    if (v) this.setAttribute('disabled', '');
    else this.removeAttribute('disabled');
  }
  get inert() {
    return this.hasAttribute('inert');
  }
  set inert(v) {
    if (v) this.setAttribute('inert', '');
    else this.removeAttribute('inert');
  }
  get tabIndex() {
    const raw = this.getAttribute('tabindex');
    if (raw !== null) {
      const parsed = Number.parseInt(raw, 10);
      return Number.isNaN(parsed) ? -1 : parsed;
    }
    if (this.tagName === 'A' || this.tagName === 'AREA') {
      return this.hasAttribute('href') ? 0 : -1;
    }
    if (['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY', 'IFRAME'].includes(this.tagName)) {
      return 0;
    }
    return -1;
  }
  set tabIndex(v) {
    this.setAttribute('tabindex', String(v));
  }
  get value() {
    return this._value ?? this.getAttribute('value') ?? '';
  }
  set value(v) {
    this._value = String(v ?? '');
  }
  get defaultValue() {
    return this.getAttribute('value') ?? '';
  }
  set defaultValue(v) {
    this.setAttribute('value', String(v ?? ''));
  }
  get checked() {
    return Boolean(this._checked ?? this.hasAttribute('checked'));
  }
  set checked(v) {
    this._checked = Boolean(v);
  }
  get options() {
    return this.querySelectorAll('option');
  }
  get selectedOptions() {
    const val = this.value;
    return this.options.filter((opt) => opt.selected || opt.value === val);
  }
  get selected() {
    return Boolean(this._selected ?? this.hasAttribute('selected'));
  }
  set selected(v) {
    this._selected = Boolean(v);
  }
  get type() {
    return this.getAttribute('type') ?? '';
  }
  set type(v) {
    this.setAttribute('type', v);
  }
  get href() {
    return this.getAttribute('href') ?? '';
  }
  set href(v) {
    this.setAttribute('href', v);
  }
  get src() {
    return this.getAttribute('src') ?? '';
  }
  set src(v) {
    this.setAttribute('src', v);
  }
  get title() {
    return this.getAttribute('title') ?? '';
  }
  set title(v) {
    this.setAttribute('title', v);
  }
  get role() {
    return this.getAttribute('role') ?? '';
  }
  set role(v) {
    this.setAttribute('role', v);
  }
  get offsetParent() {
    // Per CSSOM View spec, `position: fixed`, `display: none`, `[hidden]`, and disconnected
    // nodes return `null`. `[inert]` and `visibility: hidden` elements still have an offsetParent.
    if (this.style.position === 'fixed') return null;
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (cur.hidden || cur.style.display === 'none') return null;
      cur = cur.parentElement;
    }
    return this.isConnected ? (this.ownerDocument?.body ?? this.parentElement) : null;
  }
  get innerHTML() {
    return this.childNodes.map((c) => serializeNode(c)).join('');
  }
  set innerHTML(val) {
    for (const c of [...this.childNodes]) this.removeChild(c);
    if (!val || !this.ownerDocument) return;
    parseHtmlIntoNode(this, String(val), this.ownerDocument);
  }
  get outerHTML() {
    return serializeNode(this);
  }
  _isFocusable() {
    if (!this.isConnected) return false;
    if (this === this.ownerDocument?.body) return true;
    if (this.disabled) return false;
    if (this.tagName === 'INPUT' && this.type.toLowerCase() === 'hidden') return false;
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (
        cur.hidden ||
        cur.inert ||
        cur.style?.display === 'none' ||
        cur.style?.visibility === 'hidden'
      ) {
        return false;
      }
      cur = cur.parentElement;
    }
    if (this.hasAttribute('tabindex')) {
      const parsed = Number.parseInt(this.getAttribute('tabindex') ?? '', 10);
      return !Number.isNaN(parsed);
    }
    if (this.tagName === 'A' || this.tagName === 'AREA') {
      return this.hasAttribute('href');
    }
    return ['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY', 'IFRAME'].includes(this.tagName);
  }
  focus() {
    const doc = this.ownerDocument;
    if (!doc || !this._isFocusable()) return;
    const prev = doc.activeElement;
    if (prev === this) return;
    if (prev && prev !== doc.body) {
      prev.dispatchEvent(new MiniFocusEvent('blur', { bubbles: false, relatedTarget: this }));
      prev.dispatchEvent(new MiniFocusEvent('focusout', { bubbles: true, relatedTarget: this }));
    }
    doc.activeElement = this;
    this.dispatchEvent(new MiniFocusEvent('focus', { bubbles: false, relatedTarget: prev }));
    this.dispatchEvent(new MiniFocusEvent('focusin', { bubbles: true, relatedTarget: prev }));
  }
  blur() {
    const doc = this.ownerDocument;
    if (!doc || doc.activeElement !== this) return;
    const next = doc.body;
    doc.activeElement = next;
    this.dispatchEvent(new MiniFocusEvent('blur', { bubbles: false, relatedTarget: next }));
    this.dispatchEvent(new MiniFocusEvent('focusout', { bubbles: true, relatedTarget: next }));
  }
  click() {
    if (this.disabled) return;
    this.dispatchEvent(new MiniMouseEvent('click', { bubbles: true, cancelable: true }));
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (matchesSelector(child, selector)) out.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  matches(selector) {
    return matchesSelector(this, selector);
  }
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  getElementById(id) {
    const target = String(id);
    if (!target) return null;
    const walk = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (child.id === target) return child;
          const found = walk(child);
          if (found) return found;
        }
      }
      return null;
    };
    return walk(this);
  }
  scrollIntoView() {}
  getBoundingClientRect() {
    return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 };
  }
}

export class MiniHTMLElement extends MiniElement {}
export class MiniHTMLIFrameElement extends MiniHTMLElement {}
export class MiniSVGElement extends MiniElement {}

const HTML_VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

function decodeHtmlEntities(str) {
  return String(str)
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function parseHtmlIntoNode(parent, html, doc) {
  const stack = [parent];
  const tokenRe =
    /<!--([\s\S]*?)-->|<\/([a-zA-Z0-9:-]+)\s*>|<([a-zA-Z0-9:-]+)((?:\s+[^<>]*?)?)\s*(\/?)>|([^<]+)/g;
  let match;
  while ((match = tokenRe.exec(html)) !== null) {
    const [, commentText, closeTag, openTag, attrStr, selfClose, textChunk] = match;
    const current = stack[stack.length - 1];
    if (commentText !== undefined) {
      current.appendChild(doc.createComment(commentText));
      continue;
    }
    if (textChunk !== undefined) {
      current.appendChild(doc.createTextNode(decodeHtmlEntities(textChunk)));
      continue;
    }
    if (closeTag) {
      const lower = closeTag.toLowerCase();
      for (let i = stack.length - 1; i >= 1; i--) {
        if (stack[i].localName === lower) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    if (openTag) {
      const lower = openTag.toLowerCase();
      const el = doc.createElement(lower);
      if (attrStr) {
        const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
        let am;
        while ((am = attrRe.exec(attrStr)) !== null) {
          const name = am[1].toLowerCase();
          const val = am[2] ?? am[3] ?? am[4] ?? '';
          el.setAttribute(name, decodeHtmlEntities(val));
        }
      }
      current.appendChild(el);
      if (!selfClose && !HTML_VOID_TAGS.has(lower)) {
        stack.push(el);
      }
    }
  }
}

function serializeNode(node) {
  if (node.nodeType === 3) return escapeText(node.data);
  if (node.nodeType === 8) return `<!--${node.data}-->`;
  if (node.nodeType !== 1) return '';
  const tag = node.localName;
  const attrs = [...node._attrs.entries()]
    .map(([k, v]) => (v === '' ? ` ${k}` : ` ${k}="${escapeAttr(v)}"`))
    .join('');
  if (['img', 'br', 'hr', 'input', 'meta', 'link', 'track'].includes(tag)) {
    return `<${tag}${attrs} />`;
  }
  return `<${tag}${attrs}>${node.innerHTML}</${tag}>`;
}

export class MiniDocument extends MiniNode {
  constructor(win) {
    super(9, '#document', null);
    this.defaultView = win;
    this.visibilityState = 'visible';
    this.documentElement = new MiniHTMLElement('html', this);
    this.head = new MiniHTMLElement('head', this);
    this.body = new MiniHTMLElement('body', this);
    this.appendChild(this.documentElement);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.activeElement = this.body;
    const themeMeta = new MiniHTMLElement('meta', this);
    themeMeta.setAttribute('name', 'theme-color');
    themeMeta.setAttribute('content', '#FFFFFF');
    this.head.appendChild(themeMeta);
  }
  createElement(tag) {
    return new MiniHTMLElement(tag, this);
  }
  createElementNS(ns, tag) {
    return new MiniElement(tag, this, ns);
  }
  createTextNode(text) {
    return new MiniText(text, this);
  }
  createComment(text) {
    return new MiniComment(text, this);
  }
  createDocumentFragment() {
    return new MiniDocumentFragment(this);
  }
  querySelector(selector) {
    return this.documentElement.querySelector(selector);
  }
  querySelectorAll(selector) {
    return this.documentElement.querySelectorAll(selector);
  }
  getElementById(id) {
    return this.documentElement.getElementById(id);
  }
}

export function createMiniDom(initialUrl = 'https://aiwatchdogs.in/') {
  const storage = new Map();
  let rafId = 1;
  const rafQueue = new Map();
  let mediaDark = false;
  let mediaReducedMotion = false;
  const mediaListeners = new Map();

  const url = new URL(initialUrl);
  const win = new MiniEventTarget();
  const doc = new MiniDocument(win);

  const localStorage = {
    getItem: (k) => (storage.has(String(k)) ? storage.get(String(k)) : null),
    setItem: (k, v) => storage.set(String(k), String(v)),
    removeItem: (k) => storage.delete(String(k)),
    clear: () => storage.clear(),
  };

  const evaluateMediaQuery = (query) => {
    const q = String(query || '').toLowerCase();
    if (q.includes('prefers-color-scheme: dark')) return mediaDark;
    if (q.includes('prefers-color-scheme: light')) return !mediaDark;
    if (q.includes('prefers-reduced-motion: reduce')) return mediaReducedMotion;
    if (q.includes('prefers-reduced-motion: no-preference')) return !mediaReducedMotion;
    const maxW = q.match(/max-width\s*:\s*(\d+(?:\.\d+)?)px/);
    if (maxW) return (win.innerWidth ?? 1280) <= Number(maxW[1]);
    const minW = q.match(/min-width\s*:\s*(\d+(?:\.\d+)?)px/);
    if (minW) return (win.innerWidth ?? 1280) >= Number(minW[1]);
    if (q.includes('dark')) return mediaDark;
    return false;
  };

  Object.assign(win, {
    window: win,
    self: win,
    document: doc,
    innerWidth: 1280,
    innerHeight: 800,
    location: {
      href: url.href,
      origin: url.origin,
      pathname: url.pathname,
      search: url.search,
      hash: url.hash,
    },
    history: {
      state: null,
      pushState: (_s, _t, nextUrl) => {
        const parsed = new URL(String(nextUrl), win.location.origin);
        win.location.href = parsed.href;
        win.location.pathname = parsed.pathname;
        win.location.search = parsed.search;
        win.location.hash = parsed.hash;
      },
      replaceState: (_s, _t, nextUrl) => {
        const parsed = new URL(String(nextUrl), win.location.origin);
        win.location.href = parsed.href;
        win.location.pathname = parsed.pathname;
        win.location.search = parsed.search;
        win.location.hash = parsed.hash;
      },
    },
    navigator: { userAgent: 'MiniDOM/1.0', onLine: true, clipboard: { writeText: async () => {} } },
    localStorage,
    matchMedia: (query) => ({
      get matches() {
        return evaluateMediaQuery(query);
      },
      media: query,
      addEventListener: (_t, fn) => {
        if (!mediaListeners.has(query)) mediaListeners.set(query, new Set());
        mediaListeners.get(query).add(fn);
      },
      removeEventListener: (_t, fn) => {
        mediaListeners.get(query)?.delete(fn);
      },
    }),
    getComputedStyle: (el) => {
      let visibility = 'visible';
      let cur = el;
      while (cur && cur.nodeType === 1) {
        if (cur.style?.visibility) {
          visibility = cur.style.visibility;
          break;
        }
        cur = cur.parentElement;
      }
      return {
        display: el.hidden ? 'none' : el.style?.display || 'block',
        visibility,
        position: el.style?.position || 'static',
      };
    },
    requestAnimationFrame: (cb) => {
      const id = rafId++;
      rafQueue.set(id, cb);
      return id;
    },
    cancelAnimationFrame: (id) => {
      rafQueue.delete(id);
    },
    scrollTo: () => {},
    setTimeout: (...args) => globalThis.setTimeout(...args),
    clearTimeout: (...args) => globalThis.clearTimeout(...args),
    setInterval: (...args) => globalThis.setInterval(...args),
    clearInterval: (...args) => globalThis.clearInterval(...args),
    HTMLElement: MiniHTMLElement,
    HTMLIFrameElement: MiniHTMLIFrameElement,
    HTMLInputElement: MiniHTMLElement,
    HTMLTextAreaElement: MiniHTMLElement,
    HTMLSelectElement: MiniHTMLElement,
    HTMLButtonElement: MiniHTMLElement,
    HTMLAnchorElement: MiniHTMLElement,
    SVGElement: MiniSVGElement,
    Element: MiniElement,
    Node: MiniNode,
    Text: MiniText,
    Comment: MiniComment,
    Document: MiniDocument,
    DocumentFragment: MiniDocumentFragment,
    Event: MiniEvent,
    CustomEvent: MiniCustomEvent,
    MouseEvent: MiniMouseEvent,
    KeyboardEvent: MiniKeyboardEvent,
    FocusEvent: MiniFocusEvent,
  });

  const flushRaf = () => {
    const entries = [...rafQueue.entries()];
    rafQueue.clear();
    for (const [, cb] of entries) cb(Date.now());
  };

  const setPrefersDark = (dark) => {
    mediaDark = Boolean(dark);
    for (const [query, fns] of mediaListeners.entries()) {
      const q = String(query || '').toLowerCase();
      if (q.includes('dark') || q.includes('light')) {
        const matches = evaluateMediaQuery(query);
        for (const fn of fns) fn({ matches, media: query });
      }
    }
  };

  const setReducedMotion = (reduced) => {
    mediaReducedMotion = Boolean(reduced);
    for (const [query, fns] of mediaListeners.entries()) {
      if (String(query || '').toLowerCase().includes('reduced-motion')) {
        const matches = evaluateMediaQuery(query);
        for (const fn of fns) fn({ matches, media: query });
      }
    }
  };

  const prevGlobals = new Map();
  const keys = [
    'window',
    'document',
    'HTMLElement',
    'HTMLIFrameElement',
    'SVGElement',
    'Element',
    'Node',
    'Text',
    'Comment',
    'Document',
    'DocumentFragment',
    'CustomEvent',
    'MouseEvent',
    'KeyboardEvent',
    'FocusEvent',
    'localStorage',
    'requestAnimationFrame',
    'cancelAnimationFrame',
    'IS_REACT_ACT_ENVIRONMENT',
  ];

  const install = () => {
    for (const k of keys) {
      prevGlobals.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    }
    globalThis.window = win;
    globalThis.document = doc;
    globalThis.HTMLElement = MiniHTMLElement;
    globalThis.HTMLIFrameElement = MiniHTMLIFrameElement;
    globalThis.SVGElement = MiniSVGElement;
    globalThis.Element = MiniElement;
    globalThis.Node = MiniNode;
    globalThis.Text = MiniText;
    globalThis.Comment = MiniComment;
    globalThis.Document = MiniDocument;
    globalThis.DocumentFragment = MiniDocumentFragment;
    globalThis.CustomEvent = MiniCustomEvent;
    globalThis.MouseEvent = MiniMouseEvent;
    globalThis.KeyboardEvent = MiniKeyboardEvent;
    globalThis.FocusEvent = MiniFocusEvent;
    globalThis.localStorage = localStorage;
    globalThis.requestAnimationFrame = win.requestAnimationFrame;
    globalThis.cancelAnimationFrame = win.cancelAnimationFrame;
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  };

  const uninstall = () => {
    rafQueue.clear();
    for (const k of keys) {
      const desc = prevGlobals.get(k);
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete globalThis[k];
    }
  };

  return {
    window: win,
    document: doc,
    flushRaf,
    setPrefersDark,
    setReducedMotion,
    install,
    uninstall,
  };
}
