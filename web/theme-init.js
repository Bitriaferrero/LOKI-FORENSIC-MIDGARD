(function () {
  try {
    var theme = localStorage.getItem("lokiforensic.theme") || "default";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (error) { /* sin localStorage */ }
})();
