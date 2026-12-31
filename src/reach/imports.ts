import { parse, type ParserPlugin } from "@babel/parser";
import { packageOfSpecifier } from "./specifier.js";

export const SOURCE_EXTENSIONS: readonly string[] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"];

export interface ImportScan {
  /** Runtime imports of npm packages, in source order. */
  imports: { name: string; line: number }[];
  jsx: boolean;
  /** Line of the first require() or import() whose argument is not a plain string, or null. */
  dynamic: number | null;
  /** Babel could not read the whole file; the caller searches it as text instead. */
  failed: boolean;
}

interface AstNode {
  type: string;
  loc?: { start: { line: number } };
  [key: string]: unknown;
}

const SKIP_KEYS = new Set(["loc", "start", "end", "extra", "range", "comments", "leadingComments", "trailingComments", "innerComments", "tokens", "errors"]);

function pluginsFor(file: string): ParserPlugin[] {
  if (/\.[mc]?ts$/.test(file)) return ["typescript"];
  if (file.endsWith(".tsx")) return ["typescript", "jsx"];
  return ["jsx"];
}

const isNode = (v: unknown): v is AstNode => typeof v === "object" && v !== null && typeof (v as AstNode).type === "string";

/** The string a literal argument holds, or null when it is computed. */
function literal(node: unknown): string | null {
  if (!isNode(node)) return null;
  if (node.type === "StringLiteral") return node.value as string;
  if (node.type === "TemplateLiteral" && (node.expressions as unknown[]).length === 0) {
    const quasi = (node.quasis as { value: { cooked: string | null } }[])[0];
    return quasi?.value.cooked ?? null;
  }
  return null;
}

/** require, module.require, require.resolve or import.meta.resolve. */
function isRequireLike(callee: unknown): boolean {
  if (!isNode(callee)) return false;
  if (callee.type === "Identifier") return callee.name === "require";
  if ((callee.type !== "MemberExpression" && callee.type !== "OptionalMemberExpression") || callee.computed) return false;
  const obj = callee.object as AstNode;
  const prop = callee.property as AstNode;
  if (prop.type !== "Identifier") return false;
  if (obj.type === "Identifier") return (obj.name === "require" && prop.name === "resolve") || (obj.name === "module" && prop.name === "require");
  return prop.name === "resolve" && obj.type === "MetaProperty" && (obj.meta as AstNode).name === "import" && (obj.property as AstNode).name === "meta";
}

/** Finds the npm packages a JavaScript or TypeScript file imports at runtime. Never throws. */
export function readImports(code: string, file: string): ImportScan {
  const out: ImportScan = { imports: [], jsx: false, dynamic: null, failed: false };
  let ast: AstNode;
  try {
    const parsed = parse(code.charCodeAt(0) === 0xfeff ? code.slice(1) : code, {
      sourceType: "unambiguous",
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      plugins: pluginsFor(file),
    });
    ast = parsed as unknown as AstNode;
    if (((parsed as unknown as { errors?: unknown[] }).errors ?? []).length > 0) out.failed = true;
  } catch {
    out.failed = true;
    return out;
  }

  const add = (spec: string, node: AstNode) => {
    const name = packageOfSpecifier(spec);
    if (name !== null) out.imports.push({ name, line: node.loc?.start.line ?? 1 });
  };
  const dynamicAt = (node: AstNode) => {
    if (out.dynamic === null) out.dynamic = node.loc?.start.line ?? 1;
  };

  const stack: AstNode[] = [ast];
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    switch (node.type) {
      case "ImportDeclaration":
        if (node.importKind !== "type" && node.importKind !== "typeof") add(literal(node.source) ?? "", node);
        break;
      case "ExportNamedDeclaration":
      case "ExportAllDeclaration":
        if (node.source && node.exportKind !== "type") add(literal(node.source) ?? "", node);
        break;
      case "TSImportEqualsDeclaration": {
        const ref = node.moduleReference as AstNode;
        if (node.importKind !== "type" && ref.type === "TSExternalModuleReference") add(literal(ref.expression) ?? "", node);
        break;
      }
      case "ImportExpression": {
        const spec = literal(node.source);
        if (spec === null) dynamicAt(node);
        else add(spec, node);
        break;
      }
      case "CallExpression":
      case "OptionalCallExpression": {
        const args = node.arguments as unknown[];
        if ((isNode(node.callee) && node.callee.type === "Import") || isRequireLike(node.callee)) {
          const spec = literal(args[0]);
          if (spec === null) {
            if (args.length > 0) dynamicAt(node);
          } else add(spec, node);
        }
        break;
      }
      case "JSXElement":
      case "JSXFragment":
        out.jsx = true;
        break;
    }
    const children: AstNode[] = [];
    for (const [key, value] of Object.entries(node)) {
      if (SKIP_KEYS.has(key)) continue;
      if (Array.isArray(value)) {
        for (const v of value) if (isNode(v)) children.push(v);
      } else if (isNode(value)) children.push(value);
    }
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i] as AstNode);
  }
  out.imports.sort((a, b) => a.line - b.line);
  return out;
}
