import { constants, closeSync, lstatSync, mkdirSync, openSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { ToolError } from "./tools.js";

export function digest(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

type Step = { state: "SENDING" | "CONFIRMED" | "FAILED"; payload: string; receipt: string | null };
function disk<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError("OPERATION_STORE_UNAVAILABLE", "无法读写当前用户的操作登记库。");
  }
}

// 仅由已经确认远端拒绝或已提交其他类型作业的步骤抛出。
export class DefinitiveWriteError extends ToolError {}

export class OperationStore {
  private readonly db: DatabaseSync;
  static async open(key: string, hash: string, refreshUuid?: string) {
    const sqlite = await import("node:sqlite").catch(() => {
      throw new ToolError(
        "OPERATION_STORE_UNAVAILABLE",
        "写操作需要支持 node:sqlite 的 Node.js 运行时（22.13+ LTS）。"
      );
    });
    return new OperationStore(key, hash, sqlite.DatabaseSync, refreshUuid);
  }
  private constructor(
    private readonly key: string,
    hash: string,
    Database: typeof DatabaseSync,
    refreshUuid?: string
  ) {
    this.db = disk(() => {
      const dir = resolve(process.env.KE_OPERATION_DIR || join(homedir(), ".ke-mcp"));
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const dirStat = lstatSync(dir);
      if (!dirStat.isDirectory() || dirStat.mode & 0o077 || (process.getuid && dirStat.uid !== process.getuid()))
        throw Error();
      const path = join(dir, "operations.sqlite");
      closeSync(openSync(path, constants.O_NOFOLLOW | constants.O_CREAT | constants.O_RDWR, 0o600));
      const file = lstatSync(path);
      if (
        !file.isFile() ||
        file.nlink !== 1 ||
        file.mode & 0o077 ||
        (process.getuid && file.uid !== process.getuid())
      )
        throw Error();
      const db = new Database(path);
      try {
        db.exec(
          "PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;" +
            "CREATE TABLE IF NOT EXISTS requests (k TEXT PRIMARY KEY, digest TEXT NOT NULL, terminal TEXT);" +
            "CREATE TABLE IF NOT EXISTS steps (k TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, payload TEXT NOT NULL, receipt TEXT, PRIMARY KEY(k,name));"
        );
        db.exec("BEGIN IMMEDIATE");
        db.prepare("INSERT OR IGNORE INTO requests(k,digest) VALUES (?,?)").run(key, hash);
        if (db.prepare("SELECT digest FROM requests WHERE k=?").get(key)?.digest !== hash) {
          throw new ToolError("REQUEST_CONFLICT", "该 requestId 已登记了不同的操作或参数。");
        }
        if (refreshUuid) {
          // 旧库的 segments 步骤已冻结 UUID；新请求在登记摘要的同一事务中固定首次解析结果。
          const pins = db
            .prepare("SELECT name,payload FROM steps WHERE k=? AND name IN ('refresh-model','segments')")
            .all(key);
          for (const pin of pins) {
            const payload = JSON.parse(String(pin.payload));
            if ((pin.name === "segments" ? payload.uuid : payload) !== refreshUuid) {
              throw new ToolError("MODEL_CONFLICT", "该刷新请求首次解析的模型 UUID 已改变。");
            }
          }
          if (!pins.length)
            db.prepare("INSERT INTO steps(k,name,state,payload) VALUES (?,'refresh-model','CONFIRMED',?)").run(
              key,
              JSON.stringify(refreshUuid)
            );
        }
        db.exec("COMMIT");
        return db;
      } catch (error) {
        db.close();
        throw error;
      }
    });
  }
  close() {
    this.db.close();
  }
  step(name: string): Step | undefined {
    return disk(
      () =>
        this.db.prepare("SELECT state,payload,receipt FROM steps WHERE k=? AND name=?").get(this.key, name) as
          | Step
          | undefined
    );
  }
  // 插入与取得发送权为同一条已提交的 SQL；SENDING 永远不会重新变为可领取。
  claim(name: string, payload: unknown) {
    return disk(
      () =>
        this.db
          .prepare("INSERT OR IGNORE INTO steps(k,name,state,payload) VALUES (?,?,'SENDING',?)")
          .run(this.key, name, JSON.stringify(payload)).changes === 1
    );
  }
  recordJobHints(ids: string[]) {
    if (!ids.length) return;
    // 同一条 UPDATE 读取并合并旧回执，两个 stdio 进程不能覆盖对方已核实的 ID。
    disk(() =>
      this.db
        .prepare(
          "UPDATE steps SET receipt = (SELECT json_group_array(value) FROM (" +
            "SELECT value FROM json_each(steps.receipt) UNION SELECT value FROM json_each(?))) " +
            "WHERE k=? AND name='segments' AND state='SENDING'"
        )
        .run(JSON.stringify(ids), this.key)
    );
  }
  confirm(name: string, receipt: unknown) {
    const encoded = JSON.stringify(receipt);
    if (name === "segments") {
      const ids = receipt as string[];
      this.recordJobHints(ids);
      // 另一个进程可能已追加其他 ID。只有回执覆盖完整并集时才能确认。
      disk(() =>
        this.db
          .prepare(
            "UPDATE steps SET state='CONFIRMED',receipt=? WHERE k=? AND name='segments' " +
              "AND state='SENDING' AND json_array_length(receipt)=?"
          )
          .run(encoded, this.key, ids.length)
      );
    } else {
      disk(() =>
        this.db
          .prepare("UPDATE steps SET state='CONFIRMED',receipt=? WHERE k=? AND name=? AND state='SENDING'")
          .run(encoded, this.key, name)
      );
    }
  }
  fail(name: string, error: ToolError, confirmedJobConflict = false) {
    const failure = {
      code: error.code,
      message: error.message,
      httpStatus: error.httpStatus,
      details: error.details,
    };
    disk(() =>
      this.db
        .prepare(
          "UPDATE steps SET state='FAILED',receipt=? WHERE k=? AND name=? AND (state='SENDING' OR (state='CONFIRMED' AND ?))"
        )
        .run(JSON.stringify(failure), this.key, name, Number(confirmedJobConflict))
    );
  }
  async send(name: string, payload: unknown, action: () => Promise<unknown>) {
    if (!this.claim(name, payload)) return;
    try {
      const receipt = await action();
      this.confirm(name, receipt);
    } catch (error) {
      if (
        error instanceof ToolError &&
        (error instanceof DefinitiveWriteError ||
          error.code === "PERMISSION_DENIED" ||
          [405, 415, 422].includes(error.httpStatus ?? 0))
      ) {
        this.fail(name, error, error instanceof DefinitiveWriteError && error.code === "MODEL_CONFLICT");
        throw error;
      }
      if (error instanceof ToolError && error.code === "OPERATION_STORE_UNAVAILABLE") throw error;
      // 传输、应答解析或服务端执行结果不确定，调用方只读复核。
    }
  }
  read(name: string) {
    const step = this.step(name);
    if (step?.state === "FAILED") {
      const failure = JSON.parse(step.receipt!);
      throw new ToolError(failure.code, failure.message, failure.httpStatus, failure.details);
    }
    return step;
  }
  terminal(): unknown {
    return disk(() => {
      const value = this.db.prepare("SELECT terminal FROM requests WHERE k=?").get(this.key)?.terminal;
      return typeof value === "string" ? JSON.parse(value) : undefined;
    });
  }
  remember(value: Record<string, unknown>, observedAt: number) {
    disk(() =>
      this.db
        .prepare(
          "UPDATE requests SET terminal=? WHERE k=? AND (terminal IS NULL OR json_extract(terminal,'$.observedAt') <= ?)"
        )
        .run(JSON.stringify({ ...value, observedAt }), this.key, observedAt)
    );
  }
}

export function unknownSubmission(requestId: string, jobIds: string[] = [], step = "segments"): never {
  throw new ToolError("SUBMISSION_UNKNOWN", "尚无完整证据确认发送结果，请使用原 requestId 复核。", undefined, {
    requestId,
    step,
    jobIds,
  });
}
