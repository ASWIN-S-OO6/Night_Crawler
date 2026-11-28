/* ===========================================================================
   A minimal DOM for the dashboard runtime test.

   Night Crawler renders a self-contained HTML report whose behaviour lives
   entirely in JavaScript. Until now the project had **no** JavaScript
   engine on the build host, so the dashboard's cross-filtering could only
   be checked structurally: the attributes were present, the payload was
   consistent, the script parsed. Whether clicking a severity chip actually
   hides the other findings' rows was unproven.

   This file is the DOM the runtime test drives the real, shipped dashboard
   script against. It is deliberately small and deliberately honest:

   * it parses the **actual rendered HTML** — not a hand-written mock of it
     — so the elements the script queries are the elements the renderer
     emitted;
   * it implements only the APIs the dashboard script actually uses, and it
     implements them with browser semantics (a class toggle with a `force`
     argument, `getAttribute` returning `null` for a missing attribute, a
     descendant-combinator selector engine);
   * it does **not** fake the parts of the DOM the dashboard never touches,
     so a test that passes here is a statement about the dashboard's own
     logic rather than about the shim.

   It is test-only. Nothing in `src/` includes it, and the shipped binary
   does not carry it.

   Usage from Rust:

       __ncDom(htmlString) -> { window, document, root }
   =========================================================================== */
(function (global) {
  'use strict';

  var VOID_TAGS = {
    area: 1, base: 1, br: 1, col: 1, embed: 1, hr: 1, img: 1, input: 1,
    link: 1, meta: 1, param: 1, source: 1, track: 1, wbr: 1
  };
  var RAW_TAGS = { script: 1, style: 1, textarea: 1, title: 1 };

  /* ------------------------------------------------------------------ */
  /* classList                                                            */
  /* ------------------------------------------------------------------ */
  function ClassList(el) { this.el = el; }

  ClassList.prototype.items = function () {
    var raw = this.el.getAttribute('class') || '';
    var parts = raw.split(/\s+/);
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      if (parts[i].length) out.push(parts[i]);
    }
    return out;
  };

  ClassList.prototype.write = function (items) {
    this.el.setAttribute('class', items.join(' '));
  };

  ClassList.prototype.contains = function (name) {
    return this.items().indexOf(name) !== -1;
  };

  ClassList.prototype.add = function (name) {
    var list = this.items();
    if (list.indexOf(name) === -1) {
      list.push(name);
      this.write(list);
    }
  };

  ClassList.prototype.remove = function (name) {
    this.write(this.items().filter(function (x) { return x !== name; }));
  };

  /* `toggle(name)` flips; `toggle(name, force)` sets. A forced `false`
     removes a class that was never there — which is what the browser does,
     and what `ncApply()` relies on when it clears a dim. */
  ClassList.prototype.toggle = function (name, force) {
    var has = this.contains(name);
    var want = (force === undefined || force === null) ? !has : !!force;
    if (want) { this.add(name); } else { this.remove(name); }
    return want;
  };

  /* ------------------------------------------------------------------ */
  /* Element                                                              */
  /* ------------------------------------------------------------------ */
  function Element(tag, attrs) {
    this.tagName = String(tag).toUpperCase();
    this.nodeName = this.tagName;
    this.attributes = attrs || {};
    this.children = [];
    this.parentNode = null;
    this._text = '';
    this.style = {};
    this.classList = new ClassList(this);
    this.value = this.attributes.value !== undefined ? this.attributes.value : '';
    this._listeners = {};
  }

  Element.prototype.getAttribute = function (name) {
    return this.attributes[name] !== undefined ? this.attributes[name] : null;
  };

  Element.prototype.setAttribute = function (name, value) {
    this.attributes[name] = String(value);
  };

  Element.prototype.removeAttribute = function (name) {
    delete this.attributes[name];
  };

  Element.prototype.hasAttribute = function (name) {
    return this.attributes[name] !== undefined;
  };

  Element.prototype.appendChild = function (child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  };

  Element.prototype.getBoundingClientRect = function () {
    return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 };
  };

  Element.prototype.addEventListener = function (type, fn) {
    if (!this._listeners[type]) this._listeners[type] = [];
    this._listeners[type].push(fn);
  };

  Element.prototype.dispatchEvent = function (ev) {
    var handlers = this._listeners[ev.type] || [];
    for (var i = 0; i < handlers.length; i++) handlers[i].call(this, ev);
    return true;
  };

  Element.prototype.querySelector = function (sel) {
    var found = query(this, sel, false);
    return found.length ? found[0] : null;
  };

  Element.prototype.querySelectorAll = function (sel) {
    return query(this, sel, false);
  };

  Element.prototype.closest = function (sel) {
    var compounds = parseSelector(sel);
    var node = this;
    while (node) {
      if (matchesCompound(node, compounds[compounds.length - 1])) return node;
      node = node.parentNode;
    }
    return null;
  };

  Element.prototype.scrollIntoView = function () { /* no layout in the shim */ };

  Object.defineProperty(Element.prototype, 'id', {
    get: function () { return this.getAttribute('id') || ''; }
  });

  Object.defineProperty(Element.prototype, 'className', {
    get: function () { return this.getAttribute('class') || ''; }
  });

  Object.defineProperty(Element.prototype, 'textContent', {
    get: function () { return this._text; },
    set: function (v) { this._text = String(v); }
  });

  Object.defineProperty(Element.prototype, 'innerHTML', {
    get: function () { return this._text; },
    set: function (v) { this._text = String(v); }
  });

  /* ------------------------------------------------------------------ */
  /* Selector engine                                                      */
  /*                                                                     */
  /* The dashboard uses a small, fixed set of selectors:                */
  /*   #findings-table tbody tr                                           */
  /*   #vuln-heatmap .heatmap-cell                                        */
  /*   .nc-nav-link[data-target="nc-sec-x"]                               */
  /*   b[data-count]                                                      */
  /* so the engine implements exactly that grammar — descendant          */
  /* combinators over compound selectors of tag / id / class /          */
  /* attribute — and nothing more.                                       */
  /* ------------------------------------------------------------------ */
  var TOKEN_RE = /([#.]?)([A-Za-z0-9_-]+)|\[([A-Za-z0-9_:-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/g;

  function parseCompound(text) {
    var compound = { tag: null, id: null, classes: [], attrs: [] };
    var m;
    TOKEN_RE.lastIndex = 0;
    while ((m = TOKEN_RE.exec(text)) !== null) {
      if (m[3] !== undefined) {
        var value = null;
        if (m[4] !== undefined) value = m[4];
        else if (m[5] !== undefined) value = m[5];
        else if (m[6] !== undefined) value = m[6];
        compound.attrs.push({ name: m[3], value: value });
      } else if (m[1] === '#') {
        compound.id = m[2];
      } else if (m[1] === '.') {
        compound.classes.push(m[2]);
      } else {
        compound.tag = m[2].toLowerCase();
      }
    }
    return compound;
  }

  function parseSelector(sel) {
    var parts = String(sel).trim().split(/\s+/);
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      if (parts[i].length) out.push(parseCompound(parts[i]));
    }
    return out;
  }

  function matchesCompound(el, compound) {
    if (compound.tag && el.tagName.toLowerCase() !== compound.tag) return false;
    if (compound.id !== null && el.getAttribute('id') !== compound.id) return false;
    for (var i = 0; i < compound.classes.length; i++) {
      if (!el.classList.contains(compound.classes[i])) return false;
    }
    for (var j = 0; j < compound.attrs.length; j++) {
      var attr = compound.attrs[j];
      if (attr.value === null) {
        if (el.getAttribute(attr.name) === null) return false;
      } else if (el.getAttribute(attr.name) !== attr.value) {
        return false;
      }
    }
    return true;
  }

  function descendants(root, includeRoot) {
    var out = [];
    (function walk(node) {
      for (var i = 0; i < node.children.length; i++) {
        out.push(node.children[i]);
        walk(node.children[i]);
      }
    })(root);
    if (includeRoot) out.unshift(root);
    return out;
  }

  function query(root, sel, includeRoot) {
    var compounds = parseSelector(sel);
    if (!compounds.length) return [];
    var candidates = descendants(root, includeRoot);
    var last = compounds[compounds.length - 1];
    var out = [];
    for (var i = 0; i < candidates.length; i++) {
      var el = candidates[i];
      if (!matchesCompound(el, last)) continue;
      var ok = true;
      var idx = compounds.length - 2;
      var ancestor = el.parentNode;
      while (idx >= 0) {
        var found = false;
        while (ancestor) {
          if (matchesCompound(ancestor, compounds[idx])) {
            found = true;
            ancestor = ancestor.parentNode;
            break;
          }
          ancestor = ancestor.parentNode;
        }
        if (!found) { ok = false; break; }
        idx--;
      }
      if (ok) out.push(el);
    }
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* HTML parser                                                          */
  /* ------------------------------------------------------------------ */
  function findTagEnd(html, start) {
    var quote = '';
    for (var i = start + 1; i < html.length; i++) {
      var ch = html.charAt(i);
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        return i;
      }
    }
    return html.length;
  }

  var ATTR_RE = /([A-Za-z_:][-A-Za-z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;

  function parseAttrs(text) {
    var attrs = {};
    var m;
    ATTR_RE.lastIndex = 0;
    while ((m = ATTR_RE.exec(text)) !== null) {
      var value = '';
      if (m[2] !== undefined) value = m[2];
      else if (m[3] !== undefined) value = m[3];
      else if (m[4] !== undefined) value = m[4];
      attrs[m[1].toLowerCase()] = decodeEntities(value);
    }
    return attrs;
  }

  /* The ampersand is built at runtime so this file contains no literal
     HTML entity: an entity written here is decoded by whatever copies the
     source, and the shim would silently stop decoding. */
  var AMP = String.fromCharCode(38);

  var ENTITIES = [
    [AMP + 'lt;', '<'],
    [AMP + 'gt;', '>'],
    [AMP + 'quot;', '"'],
    [AMP + '#39;', "'"],
    [AMP + 'apos;', "'"],
    [AMP + 'nbsp;', ' ']
  ];

  function decodeEntities(text) {
    var s = String(text);
    for (var i = 0; i < ENTITIES.length; i++) {
      s = s.split(ENTITIES[i][0]).join(ENTITIES[i][1]);
    }
    /* The ampersand entity is decoded last, so a double-escaped entity
       collapses to the literal text of the entity rather than to a
       character. */
    s = s.split(AMP + 'amp;').join(AMP);
    return s;
  }

  function parseHtml(html) {
    var root = new Element('#document', {});
    var stack = [root];
    var i = 0;
    while (i < html.length) {
      var lt = html.indexOf('<', i);
      if (lt < 0) {
        stack[stack.length - 1]._text += html.slice(i);
        break;
      }
      if (lt > i) {
        stack[stack.length - 1]._text += decodeEntities(html.slice(i, lt));
      }
      if (html.slice(lt, lt + 4) === '<!--') {
        var commentEnd = html.indexOf('-->', lt + 4);
        i = commentEnd < 0 ? html.length : commentEnd + 3;
        continue;
      }
      if (html.slice(lt, lt + 2) === '<!') {
        var declEnd = html.indexOf('>', lt);
        i = declEnd < 0 ? html.length : declEnd + 1;
        continue;
      }
      if (html.slice(lt, lt + 2) === '</') {
        var closeEnd = html.indexOf('>', lt);
        var closeName = html.slice(lt + 2, closeEnd < 0 ? html.length : closeEnd)
          .trim().toLowerCase();
        for (var s = stack.length - 1; s > 0; s--) {
          if (stack[s].tagName.toLowerCase() === closeName) {
            stack.length = s;
            break;
          }
        }
        i = closeEnd < 0 ? html.length : closeEnd + 1;
        continue;
      }
      var gt = findTagEnd(html, lt);
      var raw = html.slice(lt + 1, gt);
      var selfClosing = /\/\s*$/.test(raw);
      var nameMatch = /^([a-zA-Z][^\s\/]*)/.exec(raw);
      if (!nameMatch) { i = gt + 1; continue; }
      var tag = nameMatch[1].toLowerCase();
      var el = new Element(tag, parseAttrs(raw.slice(nameMatch[1].length)));
      stack[stack.length - 1].appendChild(el);
      if (VOID_TAGS[tag] || selfClosing) { i = gt + 1; continue; }
      if (RAW_TAGS[tag]) {
        var closeAt = html.toLowerCase().indexOf('</' + tag, gt);
        el._text = closeAt < 0 ? html.slice(gt + 1) : html.slice(gt + 1, closeAt);
        if (closeAt < 0) {
          i = html.length;
        } else {
          var rawEnd = html.indexOf('>', closeAt);
          i = rawEnd < 0 ? html.length : rawEnd + 1;
        }
        continue;
      }
      stack.push(el);
      i = gt + 1;
    }
    return root;
  }

  /* ------------------------------------------------------------------ */
  /* Document and window                                                  */
  /* ------------------------------------------------------------------ */
  function makeEvent(type, target) {
    return { type: type, target: target, preventDefault: function () {}, stopPropagation: function () {} };
  }

  function build(html) {
    var root = parseHtml(String(html));

    var doc = {
      readyState: 'complete',
      _root: root,
      _listeners: {},
      getElementById: function (id) {
        var all = descendants(this._root, false);
        for (var i = 0; i < all.length; i++) {
          if (all[i].getAttribute('id') === id) return all[i];
        }
        return null;
      },
      querySelector: function (sel) {
        var found = query(this._root, sel, false);
        return found.length ? found[0] : null;
      },
      querySelectorAll: function (sel) { return query(this._root, sel, false); },
      createElement: function (tag) { return new Element(tag, {}); },
      addEventListener: function (type, fn) {
        if (!this._listeners[type]) this._listeners[type] = [];
        this._listeners[type].push(fn);
      },
      dispatchEvent: function (ev) {
        var handlers = this._listeners[ev.type] || [];
        for (var i = 0; i < handlers.length; i++) handlers[i].call(this, ev);
        return true;
      }
    };

    var win = {
      NC_DASHBOARD: null,
      location: { hash: '' },
      scrollY: 0,
      innerWidth: 1600,
      innerHeight: 900,
      _listeners: {},
      addEventListener: function (type, fn) {
        if (!this._listeners[type]) this._listeners[type] = [];
        this._listeners[type].push(fn);
      },
      dispatchEvent: function (ev) {
        var handlers = this._listeners[ev.type] || [];
        for (var i = 0; i < handlers.length; i++) handlers[i].call(this, ev);
        return true;
      }
    };
    win.window = win;
    win.document = doc;
    doc.defaultView = win;
    doc.createEvent = function (type) { return makeEvent(type, null); };

    return { window: win, document: doc, root: root };
  }

  global.__ncDom = build;
})(typeof globalThis !== 'undefined' ? globalThis : this);
