import { readFileSync, writeFileSync } from 'node:fs';
const file = new URL('../node_modules/@shlinkio/shlink-web-component/dist/index.js', import.meta.url);
let source = readFileSync(file, 'utf8');

if (source.includes('data-hiyyg-overview-create')) {
  console.log('overview advanced-options patch already applied');
  process.exit(0);
}

const stateAnchor = '$c = cc(() => {\n\tlet { shortUrlsList: e, listShortUrls: t } = ro(),';
if (!source.includes(stateAnchor)) {
  throw new Error('Could not find overview component to patch');
}
source = source.replace(
  stateAnchor,
  '$c = cc(() => {\n\tlet [hiyygAdv, hiyygSetAdv] = I(!1);\n\tlet { shortUrlsList: e, listShortUrls: t } = ro(),',
);

const card = `/* @__PURE__ */ z(Zc, {
				title: "Create a short URL",
				titleLinkText: "Advanced options",
				titleLink: \`\${u}/create-short-url\`,
				children: /* @__PURE__ */ z(Sc, { basicMode: !0 })
			})`;

if (!source.includes(card)) {
  throw new Error('Could not find overview Advanced options card to patch');
}

const replacement = `/* @__PURE__ */ B(_, {
				className: "card",
				"data-hiyyg-overview-create": "true",
				children: [/* @__PURE__ */ B(_.Header, {
					className: "flex justify-between items-center",
					children: [
						/* @__PURE__ */ z("span", {
							className: "sm:hidden",
							children: "Create a short URL"
						}),
						/* @__PURE__ */ z("h5", {
							className: "hidden sm:inline",
							children: "Create a short URL"
						}),
						/* @__PURE__ */ z("button", {
							type: "button",
							className: "text-lm-brand dark:text-dm-brand cursor-pointer bg-transparent border-0 p-0",
							onClick: () => hiyygSetAdv((open) => !open),
							children: hiyygAdv ? "Hide advanced options" : "Advanced options »"
						})
					]
				}), /* @__PURE__ */ z(_.Body, { children: /* @__PURE__ */ z(Sc, { basicMode: !hiyygAdv }) })]
			})`;

source = source.replace(card, replacement);
writeFileSync(file, source);
console.log('patched overview Advanced options to expand inline');
