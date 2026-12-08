import hive from "node-sql-parser/build/hive.js";
import type { Select } from "node-sql-parser";
import { ToolError } from "./tools.js";

const parser = new hive.Parser();
const dialect = { database: "Hive" };
const functions = new Set((
  "COUNT SUM AVG MIN MAX STDDEV STDDEV_POP STDDEV_SAMP VAR_POP VAR_SAMP " +
  "ABS CEIL CEILING FLOOR ROUND MOD POWER SQRT UPPER LOWER LENGTH TRIM LTRIM RTRIM CONCAT SUBSTR SUBSTRING " +
  "COALESCE NULLIF IF IFNULL NVL YEAR MONTH DAY DAYOFMONTH TO_DATE DATE_ADD DATE_SUB DATEDIFF " +
  "CURRENT_DATE CURRENT_TIMESTAMP ROW_NUMBER RANK DENSE_RANK LAG LEAD FIRST_VALUE LAST_VALUE"
).split(" "));
const expressionTypes = new Set((
  "select expr column_ref aggr_func function binary_expr unary_expr expr_list number bigint bool null " +
  "single_quote_string double_quote_string string date timestamp star default cast case when else interval window ASC DESC"
).split(" "));
const selectClauses = new Set(
  "type with distinct columns from where groupby having orderby limit window _next set_op _orderby _limit parentheses parentheses_symbol _parentheses".split(" ")
);

function invalidSql(): never {
  throw new ToolError("INVALID_ARGUMENT", "请提供一条受支持的只读 SELECT。可使用普通表、CTE、JOIN 和内置分析函数。");
}

function checkNode(node: unknown) {
  if (Array.isArray(node)) { node.forEach(checkNode); return; }
  if (!node || typeof node !== "object") return;
  const n = node as Record<string, unknown>;
  if (n.type === "origin" && ["CURRENT_DATE", "CURRENT_TIMESTAMP"].includes(String(n.value).toUpperCase())) return;
  if (typeof n.type === "string" && !expressionTypes.has(n.type)) invalidSql();
  if (n.type === "select" && Object.keys(n).some(key => n[key] != null && !selectClauses.has(key))) invalidSql();
  if (n.type === "function") {
    const name = n.name as { schema?: unknown; name?: { value: string }[] };
    if (name.schema || name.name?.length !== 1 || !functions.has(name.name[0].value.toUpperCase())) invalidSql();
  }
  if (n.type === "aggr_func" && !functions.has(String(n.name).toUpperCase())) invalidSql();
  // 普通表及列使用 KE 标识符，排除文件路径、带引号分隔符的标识符和表值函数。
  for (const key of ["db", "table", "column", "as"]) {
    const value = n[key];
    if (typeof value === "string" && value !== "*" && !/^[\p{L}\p{N}_$ -]+$/u.test(value)) invalidSql();
  }
  if (n.type === "default" && !/^[\p{L}\p{N}_$ -]+$/u.test(String(n.value))) invalidSql();
  if (n.type === "single_quote_string" && !/^(?:[^']|'')*$/.test(String(n.value))) invalidSql();
  if (n.type === "double_quote_string" && !/^(?:[^"]|"")*$/.test(String(n.value))) invalidSql();
  Object.values(n).forEach(checkNode);
}

export function boundedSelect(sql: string, limit: number) {
  // KE 与部分下推引擎对反斜杠转义的解释不同。
  if (/[\\\u0000]/.test(sql) || sql.includes("${")) invalidSql();
  try {
    const parsed = parser.astify(sql, dialect);
    const statements = Array.isArray(parsed) ? parsed : [parsed];
    if (statements.length !== 1 || statements[0].type !== "select") invalidSql();
    const query: Select = statements[0];
    checkNode(query);
    let tail = query;
    while (tail._next) tail = tail._next;
    // 带括号的集合分支可以有自己的 LIMIT；整个集合的上限需放在括号外。
    const global = !!(query._limit || query._orderby || (tail !== query && tail.parentheses_symbol));
    const owner = global ? query : tail;
    const key = global ? "_limit" : "limit";
    const bound = owner[key];
    if (bound) {
      if (bound.value.some(v => v.type !== "number" || !Number.isSafeInteger(v.value) || v.value < 0)) invalidSql();
      const count = bound.value[bound.seperator === "," ? 1 : 0];
      if (!count) invalidSql();
      count.value = Math.min(count.value, limit + 1);
    } else {
      owner[key] = { seperator: "", value: [{ type: "number", value: limit + 1 }] };
    }
    return parser.sqlify(query, dialect);
  } catch {
    // 解析器错误可能包含原始 SQL。
    return invalidSql();
  }
}
