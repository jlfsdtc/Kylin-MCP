import { ToolError } from "./tools.js";

export function identifier(value: string) {
  if (!value || /[\u0000-\u001f]/.test(value))
    throw new ToolError("UNSUPPORTED_SEMANTIC", "标识符包含不支持的字符。");
  return '"' + value.replaceAll('"', '""') + '"';
}

const invalid = () => new ToolError("INVALID_ARGUMENT", "过滤值与维度类型或可表示的范围不符。");
function validDate(value: string) {
  const d = new Date(value + "T00:00:00Z");
  return /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(d.valueOf()) && d.toISOString().slice(0, 10) === value;
}

export function literal(value: string | number | boolean, dataType: string): string {
  const t = dataType.toLowerCase().trim();
  if (/^(?:var)?char(?:\(\d+\))?$|^string$/.test(t)) {
    if (typeof value !== "string") throw invalid();
    // 用独立字符表达式保留反斜杠，不依赖不同 KE 解析器的反斜杠转义设置。
    const pieces = value.split(/([\\\u0000-\u001f])/);
    return (
      "(" +
      pieces
        .map((p, i) => (i % 2 ? "CHR(" + p.charCodeAt(0) + ")" : "'" + p.replaceAll("'", "''") + "'"))
        .join(" || ") +
      ")"
    );
  }
  if (t === "boolean") {
    if (typeof value !== "boolean") throw invalid();
    return value ? "TRUE" : "FALSE";
  }
  if (t === "date") {
    if (typeof value !== "string" || !validDate(value)) throw invalid();
    return "DATE '" + value + "'";
  }
  if (/^(timestamp|datetime)(\(\d+\))?$/.test(t)) {
    if (
      typeof value !== "string" ||
      !/^\d{4}-\d\d-\d\d[ T](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?$/.test(value) ||
      !validDate(value.slice(0, 10))
    )
      throw invalid();
    return "TIMESTAMP '" + value.replace("T", " ") + "'";
  }
  const bits: Record<string, number> = { tinyint: 8, smallint: 16, int: 32, integer: 32, bigint: 64, long: 64 };
  const str = String(value);
  if (Object.hasOwn(bits, t)) {
    if (!/^[+-]?\d+$/.test(str) || (typeof value === "number" && !Number.isSafeInteger(value))) throw invalid();
    const n = BigInt(str),
      bound = 1n << BigInt(bits[t] - 1);
    if (n < -bound || n >= bound) throw invalid();
    return n.toString();
  }
  const decimal = /^(?:decimal|numeric)(?:\((\d+)\s*,\s*(\d+)\))?$/.exec(t);
  if (decimal) {
    if (!/^[+-]?\d+(?:\.\d+)?$/.test(str) || (typeof value === "number" && !Number.isSafeInteger(value)))
      throw invalid();
    const [whole, fraction = ""] = str.replace(/^[+-]/, "").split(".");
    if (
      decimal[1] &&
      (whole.replace(/^0+/, "").length > Number(decimal[1]) - Number(decimal[2]) ||
        fraction.length > Number(decimal[2]))
    )
      throw invalid();
    return str;
  }
  if (/^(double|float|real)( precision)?$/.test(t)) {
    if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][+-]?\d+)?$/.test(str) || !Number.isFinite(Number(str)))
      throw invalid();
    return str;
  }
  throw new ToolError("UNSUPPORTED_SEMANTIC", "此维度类型暂不支持该过滤操作。");
}
