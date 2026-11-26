// "Select all" for a card's accounts. The page works without it.
document.addEventListener("change", function (e) {
  var box = e.target;
  if (!box.matches("input[data-all]")) return;
  box.closest("table").querySelectorAll("input[name=keep]").forEach(function (b) { b.checked = box.checked; });
});
