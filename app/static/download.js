// Descarga del informe. El servidor no guarda nada: la página ya trae el Markdown y el JSON
// en <script type="application/json"> y el archivo se arma en el navegador.
(function () {
  document.querySelectorAll("[data-download]").forEach(function (button) {
    const source = document.getElementById(button.dataset.download);
    if (!source || typeof Blob === "undefined" || !window.URL) return;
    button.hidden = false;
    button.addEventListener("click", function () {
      const value = JSON.parse(source.textContent);
      const text = typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n";
      const url = URL.createObjectURL(new Blob([text], { type: button.dataset.type + ";charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = button.dataset.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });
  });
})();
