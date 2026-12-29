// Takes out of a listing's Markdown what could run on the store's pages: raw HTML, and links or
// images that aren't http(s), mailto, anchors or relative.
const SAFE = /^(https?:|mailto:|#|\.{0,2}\/|[^:]*$)/i;

/** A Sätteri mdast plugin. */
export const safeMarkdown = {
  name: 'kubeslop-safe-markdown',
  html(node, ctx) {
    ctx.removeNode(node);
  },
  link(node, ctx) {
    if (!SAFE.test(node.url ?? '')) ctx.replaceNode(node, node.children);
  },
  image(node, ctx) {
    if (!SAFE.test(node.url ?? '')) ctx.removeNode(node);
  },
  definition(node, ctx) {
    if (!SAFE.test(node.url ?? '')) ctx.removeNode(node);
  },
};
