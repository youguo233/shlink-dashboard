import { readFileSync, writeFileSync } from 'node:fs';
const file = new URL('../node_modules/@shlinkio/shlink-web-component/dist/index.js', import.meta.url);
let source = readFileSync(file, 'utf8');
let changed = false;

// Patch 1: Overview page "Advanced options" expands inline instead of navigating away
if (!source.includes('data-hiyyg-overview-create')) {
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
  changed = true;
  console.log('patched overview Advanced options to expand inline');
}

// Patch 2: Per-redirect-rule password support in RedirectRuleModal (Qu) & RedirectRuleCard ($u)
if (!source.includes('data-hiyyg-rule-pwd-slot')) {
  const quOld = `, Qu = ({ isOpen: e, onClose: t, onSave: n, initialData: r }) => {
	let [i, a] = I(r ?? {
		longUrl: "",
		conditions: []
	}), o = N(() => {
		i && n(i), t();
	}, [
		n,
		i,
		t
	]), s = N(() => a(({ longUrl: e, conditions: t }) => ({
		longUrl: e,
		conditions: [...t, {
			type: "device",
			matchValue: null,
			matchKey: null
		}]
	})), []), c = N((e, t) => a(({ longUrl: n, conditions: r }) => {
		let i = [...r];
		return i[e] = t, {
			longUrl: n,
			conditions: i
		};
	}), []), l = N((e) => a(({ longUrl: t, conditions: n }) => {
		let r = [...n];
		return r.splice(e, 1), {
			longUrl: t,
			conditions: r
		};
	}), []), u = vt(null), d = N(() => a(r ?? {
		longUrl: "",
		conditions: []
	}), [r]);
	return P(() => {
		let t = new MutationObserver(() => {
			u.current && e && (u.current.focus(), t.disconnect());
		});
		return t.observe(document.body, {
			childList: !0,
			subtree: !0
		}), () => t.disconnect();
	}, [e]), /* @__PURE__ */ B(v, {
		size: "xl",
		title: "Redirect rule",
		open: e,
		onClose: t,
		onClosed: d,
		onConfirm: o,
		confirmDisabled: i.conditions.length === 0,
		confirmText: "Confirm",
		children: [
			/* @__PURE__ */ z(E, {
				label: "Long URL:",
				type: "url",
				placeholder: "https://www.example.com",
				value: i.longUrl,
				onChange: (e) => a((t) => ({
					...t,
					longUrl: e.target.value
				})),
				hiddenRequired: !0,
				ref: u
			}),
			/* @__PURE__ */ z("hr", {}),
			/* @__PURE__ */ B("div", {
				className: "flex justify-between",
				children: [/* @__PURE__ */ z("b", { children: "Conditions:" }), /* @__PURE__ */ z(g, {
					className: "[&]:px-1.5",
					variant: "secondary",
					"aria-label": "Add condition",
					onClick: s,
					children: /* @__PURE__ */ z(V, { icon: un })
				})]
			}),
			i.conditions.length === 0 && /* @__PURE__ */ z("div", {
				className: "text-center",
				children: /* @__PURE__ */ z("i", { children: "Add conditions..." })
			}),
			i.conditions.length > 0 && /* @__PURE__ */ z("div", {
				className: "pr-3 mt-6 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6",
				children: i.conditions.map((e, t) => /* @__PURE__ */ z(Zu, {
					condition: e,
					onConditionChange: (e) => c(t, e),
					onDelete: () => l(t)
				}, \`\${t}_\${e.type}\`))
			})
		]
	});
}`;

  if (!source.includes(quOld)) {
    throw new Error('Could not find RedirectRuleModal (Qu) to patch');
  }

  const quNew = `, Qu = ({ isOpen: e, onClose: t, onSave: n, initialData: r }) => {
	let [i, a] = I(r ?? {
		longUrl: "",
		conditions: []
	}), hiyygSlotRef = vt(null), hiyygSetPwd = N((next) => a((prev) => ({
		...prev,
		__hiyygPwd: next
	})), []), o = N(() => {
		i && n(i), t();
	}, [
		n,
		i,
		t
	]), s = N(() => a((prev) => ({
		...prev,
		conditions: [...prev.conditions, {
			type: "device",
			matchValue: null,
			matchKey: null
		}]
	})), []), c = N((e, t) => a((prev) => {
		let next = [...prev.conditions];
		return next[e] = t, {
			...prev,
			conditions: next
		};
	}), []), l = N((e) => a((prev) => {
		let next = [...prev.conditions];
		return next.splice(e, 1), {
			...prev,
			conditions: next
		};
	}), []), u = vt(null), d = N(() => a(r ?? {
		longUrl: "",
		conditions: []
	}), [r]);
	P(() => {
		e && a(r ?? {
			longUrl: "",
			conditions: []
		});
	}, [e, r]);
	P(() => {
		let el = hiyygSlotRef.current;
		if (!el) return;
		el.__hiyygPwd = i.__hiyygPwd ?? null;
		el.__hiyygSetPwd = hiyygSetPwd;
		el.dispatchEvent(new CustomEvent("hiyyg-rule-pwd-slot-update"));
	}, [e, i.__hiyygPwd, hiyygSetPwd]);
	let hiyygPwdInvalid = i.__hiyygPwd?.action === "require_password" && !i.__hiyygPwd?.hasExistingPassword && !(i.__hiyygPwd?.password || "").trim();
	return P(() => {
		let t = new MutationObserver(() => {
			u.current && e && (u.current.focus(), t.disconnect());
		});
		return t.observe(document.body, {
			childList: !0,
			subtree: !0
		}), () => t.disconnect();
	}, [e]), /* @__PURE__ */ B(v, {
		size: "xl",
		title: "Redirect rule",
		open: e,
		onClose: t,
		onClosed: d,
		onConfirm: o,
		confirmDisabled: i.conditions.length === 0 || hiyygPwdInvalid,
		confirmText: "Confirm",
		children: [
			/* @__PURE__ */ z(E, {
				label: "Long URL:",
				type: "url",
				placeholder: "https://www.example.com",
				value: i.longUrl,
				onChange: (e) => a((t) => ({
					...t,
					longUrl: e.target.value
				})),
				hiddenRequired: !0,
				ref: u
			}),
			/* @__PURE__ */ z("hr", {}),
			/* @__PURE__ */ B("div", {
				className: "flex justify-between",
				children: [/* @__PURE__ */ z("b", { children: "Conditions:" }), /* @__PURE__ */ z(g, {
					className: "[&]:px-1.5",
					variant: "secondary",
					"aria-label": "Add condition",
					onClick: s,
					children: /* @__PURE__ */ z(V, { icon: un })
				})]
			}),
			i.conditions.length === 0 && /* @__PURE__ */ z("div", {
				className: "text-center",
				children: /* @__PURE__ */ z("i", { children: "Add conditions..." })
			}),
			i.conditions.length > 0 && /* @__PURE__ */ z("div", {
				className: "pr-3 mt-6 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6",
				children: i.conditions.map((e, t) => /* @__PURE__ */ z(Zu, {
					condition: e,
					onConditionChange: (e) => c(t, e),
					onDelete: () => l(t)
				}, \`\${t}_\${e.type}\`))
			}),
			/* @__PURE__ */ z("div", {
				ref: hiyygSlotRef,
				"data-hiyyg-rule-pwd-slot": "true",
				className: "mt-5 pt-4 border-t border-lm-border dark:border-dm-border"
			})
		]
	});
}`;

  source = source.replace(quOld, quNew);

  const badgeAnchor = `							e.type === "browser" && /* @__PURE__ */ B(R, { children: ["Browser is ", e.matchValue] })
						]
					}, \`\${e.type}_\${t}\`))]
				})]
			}),`;

  if (!source.includes(badgeAnchor)) {
    throw new Error('Could not find RedirectRuleCard ($u) badge anchor to patch');
  }

  const badgeReplacement = `							e.type === "browser" && /* @__PURE__ */ B(R, { children: ["Browser is ", e.matchValue] })
						]
					}, \`\${e.type}_\${t}\`))]
				}), n.__hiyygPwd?.action === "require_password" && /* @__PURE__ */ B("div", {
					className: "mt-2 flex flex-wrap items-center gap-2",
					"data-testid": "rule-password-badge",
					children: [/* @__PURE__ */ z("span", {
						className: "inline-flex items-center gap-1 rounded-md border border-lm-border dark:border-dm-border bg-lm-secondary dark:bg-dm-secondary px-2 py-0.5 text-xs font-medium text-lm-text dark:text-dm-text",
						children: "Password required"
					}), n.__hiyygPwd?.hint && /* @__PURE__ */ z("span", {
						className: "text-xs opacity-75",
						children: ["Hint: ", n.__hiyygPwd.hint]
					})]
				}), n.__hiyygPwd?.action === "bypass_link_password" && /* @__PURE__ */ z("div", {
					className: "mt-2",
					"data-testid": "rule-bypass-badge",
					children: /* @__PURE__ */ z("span", {
						className: "inline-flex items-center gap-1 rounded-md border border-green-300 dark:border-green-800 bg-green-50 dark:bg-green-950/40 px-2 py-0.5 text-xs font-medium text-green-800 dark:text-green-300",
						children: "Bypass password"
					})
				})]
			}),`;

  source = source.replace(badgeAnchor, badgeReplacement);
  changed = true;
  console.log('patched RedirectRuleModal & RedirectRuleCard for per-rule passwords');
}

if (changed) {
  writeFileSync(file, source);
} else {
  console.log('shlink-web-component patches already applied');
}
