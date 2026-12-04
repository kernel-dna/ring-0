const ALLOWED_TAGS = new Set(['BR', 'STRONG', 'EM', 'B', 'I', 'HR', 'CODE', 'SPAN', 'DIV']);
const ALLOWED_ATTRS = new Set(['style', 'class']);

function sanitizeNode(node) {
    if (!node || !node.childNodes) return;
    const children = Array.from(node.childNodes);
    children.forEach((child) => {
        if (child.nodeType === Node.ELEMENT_NODE) {
            const tag = child.tagName.toUpperCase();
            if (!ALLOWED_TAGS.has(tag)) {
                const text = document.createTextNode(child.textContent || '');
                child.replaceWith(text);
                return;
            }
            const attrs = Array.from(child.attributes || []);
            attrs.forEach((attr) => {
                const name = attr.name.toLowerCase();
                if (!ALLOWED_ATTRS.has(name)) {
                    child.removeAttribute(attr.name);
                }
            });
            sanitizeNode(child);
        }
    });
}

export function sanitizeHtml(value) {
    const raw = value === null || value === undefined ? '' : String(value);
    const template = document.createElement('template');
    template.innerHTML = raw;
    sanitizeNode(template.content);
    return template.innerHTML;
}

export function setSafeHtml(node, html) {
    if (!node) return;
    node.innerHTML = sanitizeHtml(html);
}

// Sanitize all d3 html() calls automatically.
export function patchD3Html(d3) {
    if (!d3 || !d3.selection || !d3.selection.prototype || window.__d3HtmlSanitizedPatch) return;
    window.__d3HtmlSanitizedPatch = true;
    const originalHtml = d3.selection.prototype.html;
    d3.selection.prototype.html = function patchedHtml(value) {
        if (typeof value === 'string') {
            return originalHtml.call(this, sanitizeHtml(value));
        }
        if (typeof value === 'function') {
            return originalHtml.call(this, function d3HtmlWrapper(...args) {
                const result = value.apply(this, args);
                return typeof result === 'string' ? sanitizeHtml(result) : result;
            });
        }
        return originalHtml.call(this, value);
    };
}
