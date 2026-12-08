import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./app.css";

const blockDrop = (event: DragEvent) => {
  event.preventDefault();
  event.stopPropagation();
};
window.addEventListener("dragover", blockDrop);
window.addEventListener("drop", blockDrop);

createRoot(document.getElementById("root")!).render(
  <React.StrictMode><App /></React.StrictMode>,
);
