/**
 * Safe printing utility designed for iframe & browser environments.
 * Uses a sandboxed hidden iframe with srcdoc so it never relies on window.open()
 * or document.write(), avoiding popup blockers and reducing script exposure.
 */
export function safePrintHtml(htmlContent: string, title = "Impressão Oficial MPLA"): boolean {
  try {
    const existingFrame = document.getElementById("__mpla_print_frame__");
    if (existingFrame) {
      existingFrame.remove();
    }

    const iframe = document.createElement("iframe");
    iframe.id = "__mpla_print_frame__";
    iframe.title = title;
    // Allow modals/printing without executing arbitrary scripts inside the print document
    iframe.setAttribute("sandbox", "allow-modals allow-same-origin");
    iframe.style.position = "fixed";
    iframe.style.right = "0";
    iframe.style.bottom = "0";
    iframe.style.width = "0";
    iframe.style.height = "0";
    iframe.style.border = "0";
    iframe.style.visibility = "hidden";

    iframe.onload = () => {
      setTimeout(() => {
        try {
          iframe.contentWindow?.focus();
          iframe.contentWindow?.print();
        } catch (e) {
          console.error("Iframe print execution failed:", e);
        } finally {
          setTimeout(() => {
            iframe.remove();
          }, 3000);
        }
      }, 250);
    };

    iframe.srcdoc = htmlContent;
    document.body.appendChild(iframe);
    return true;
  } catch (frameErr) {
    console.error("All print methods failed:", frameErr);
    return false;
  }
}
