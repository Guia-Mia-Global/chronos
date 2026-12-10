import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { restoreNetworks } from "./lib/networks";
import "./styles.css";

// Beacon networks the user added earlier become known again before any capsule is read.
restoreNetworks();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
