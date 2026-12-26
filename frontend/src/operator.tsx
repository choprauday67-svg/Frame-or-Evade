import { createContext, type FormEvent, type ReactNode, useContext, useState } from "react";
import { ApiError, checkToken, post } from "./api";

interface Operator {
  name: string;
  token: string;
}
interface OperatorContext {
  operator: Operator | null;
  /** POST as the operator. Opens the sign-in form and fails if nobody is signed in. */
  act: <T>(path: string, body?: object) => Promise<T>;
  openSignIn: () => void;
  signOut: () => void;
}

const Context = createContext<OperatorContext | null>(null);
// Session storage: gone when the tab closes, and never part of the built page.
const KEY = "foe-operator";

function stored(): Operator | null {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? "null") as Operator | null;
  } catch {
    return null;
  }
}

export function useOperator(): OperatorContext {
  const value = useContext(Context);
  if (!value) throw new Error("OperatorProvider is missing");
  return value;
}

export function OperatorProvider({ children }: { children: ReactNode }) {
  const [operator, setOperator] = useState(stored);
  const [open, setOpen] = useState(false);

  const signOut = () => {
    sessionStorage.removeItem(KEY);
    setOperator(null);
  };
  const act = async <T,>(path: string, body: object = {}): Promise<T> => {
    if (!operator) {
      setOpen(true);
      throw new ApiError(401, "Sign in as operator first");
    }
    try {
      return await post<T>(path, operator.token, { operator: operator.name, ...body });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        signOut();
        setOpen(true);
      }
      throw error;
    }
  };
  const signIn = (value: Operator) => {
    sessionStorage.setItem(KEY, JSON.stringify(value));
    setOperator(value);
    setOpen(false);
  };

  return (
    <Context.Provider value={{ operator, act, signOut, openSignIn: () => setOpen(true) }}>
      {children}
      {open && <SignIn onDone={signIn} onClose={() => setOpen(false)} />}
    </Context.Provider>
  );
}

function SignIn({ onDone, onClose }: { onDone: (o: Operator) => void; onClose: () => void }) {
  const [name, setName] = useState("operator");
  const [token, setToken] = useState("");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      if (await checkToken(token.trim())) return onDone({ name: name.trim(), token: token.trim() });
      setProblem("The backend does not accept this token.");
    } catch (error) {
      setProblem((error as Error).message);
    }
    setBusy(false);
  };

  return (
    <dialog
      ref={(node) => {
        if (node && !node.open) node.showModal();
      }}
      onClose={onClose}
      className="m-auto w-96 max-w-[92vw] rounded-lg p-6 text-ink backdrop:bg-ink/50"
      aria-labelledby="sign-in"
    >
      <form onSubmit={(e) => void submit(e)} className="space-y-4">
        <h2 id="sign-in" className="text-xl font-bold">
          Operator sign-in
        </h2>
        <p className="text-soft">
          Launching, approving and resetting need the operator token. It is OPERATOR_API_TOKEN in the
          project's .env file.
        </p>
        <label className="block">
          Your name, for the audit log
          <input
            className="mt-1 block w-full rounded-md border border-ink/30 px-2 py-1.5"
            value={name}
            maxLength={64}
            required
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label className="block">
          Operator token
          <input
            type="password"
            autoComplete="off"
            className="mt-1 block w-full rounded-md border border-ink/30 px-2 py-1.5"
            value={token}
            required
            onChange={(e) => setToken(e.target.value)}
          />
        </label>
        {problem && (
          <p role="alert" className="font-medium text-bad">
            {problem}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-main" disabled={busy}>
            Sign in
          </button>
        </div>
      </form>
    </dialog>
  );
}
