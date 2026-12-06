export interface JsBoxNetworkEndpoint {
  mode: string;
}

export interface JsBoxInfo {
  id: string;
  name?: string;
  image?: string;
  memoryMib?: number;
  cpus?: number;
  privileged?: boolean;
  network?: {
    outbound: JsBoxNetworkEndpoint;
    inbound: JsBoxNetworkEndpoint;
  };
  state: {
    status: string;
  };
}

export interface JsExecStream {
  next(): Promise<string | null>;
}

export interface JsExecStdin {
  write(data: Uint8Array): Promise<void>;
  close(): Promise<void>;
}

export interface JsExecWaitResult {
  exitCode: number;
  errorMessage?: string | null;
}

export interface JsExecutionHandle {
  stdout(): Promise<JsExecStream>;
  stderr(): Promise<JsExecStream>;
  stdin(): Promise<JsExecStdin>;
  wait(): Promise<JsExecWaitResult>;
}

export interface JsBoxHandle {
  info(): Promise<JsBoxInfo>;
  start(): Promise<void>;
  stop(): Promise<void>;
  exec(
    program: string,
    args: string[],
    env: Array<[string, string]>,
    tty: boolean,
    user: string | null,
    timeoutSeconds: number,
    cwd?: string,
  ): Promise<JsExecutionHandle>;
}

export interface JsBoxCreateOptions {
  image: string;
  cpus: number;
  memoryMib: number;
  diskSizeGb: number;
  detach: boolean;
  security: {
    jailerEnabled: boolean;
    seccompEnabled: boolean;
  };
  network: {
    outbound: JsBoxNetworkEndpoint;
    inbound: JsBoxNetworkEndpoint;
  };
  entrypoint: string[];
  cmd: string[];
}

export interface Boxlite {
  listInfo(): Promise<JsBoxInfo[]>;
  getInfo(idOrName: string): Promise<JsBoxInfo | null>;
  get(idOrName: string): Promise<JsBoxHandle | null>;
  create(options: JsBoxCreateOptions, name?: string): Promise<JsBoxHandle>;
  remove(id: string, force: boolean): Promise<void>;
}

export declare class JsBoxlite implements Boxlite {
  constructor(options: { homeDir: string });
  listInfo(): Promise<JsBoxInfo[]>;
  getInfo(idOrName: string): Promise<JsBoxInfo | null>;
  get(idOrName: string): Promise<JsBoxHandle | null>;
  create(options: JsBoxCreateOptions, name?: string): Promise<JsBoxHandle>;
  remove(id: string, force: boolean): Promise<void>;
  shutdown(timeout?: number | null): Promise<void>;
}
