import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./index.css";
import { OperatorProvider } from "./operator";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <OperatorProvider>
      <App />
    </OperatorProvider>
  </StrictMode>,
);
