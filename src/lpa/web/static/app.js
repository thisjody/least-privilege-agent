// A card's checkboxes: "Select all", and the "Remove N checked, keep M" button kept in step with the boxes.
// The page works without it: the server renders the counts as served and counts the boxes actually sent.
function recount(form) {
  var btn = form.querySelector("button[data-total]");
  if (!btn) return;
  var total = parseInt(btn.getAttribute("data-total"), 10);
  var n = form.querySelectorAll("input[name=keep]:checked").length;
  btn.textContent = "Remove " + n.toLocaleString("en-US") + " checked, keep " + (total - n).toLocaleString("en-US");
  btn.disabled = n === 0 || n === total;   // all or none checked: the server refuses it (use Approve or Reject)
}

document.addEventListener("change", function (e) {
  var box = e.target;
  if (box.matches("input[data-all]")) {
    box.closest("table").querySelectorAll("input[name=keep]").forEach(function (b) { b.checked = box.checked; });
  }
  if (box.form && box.matches("input[type=checkbox]")) recount(box.form);
});

// a page restored from the back/forward cache keeps the boxes as they were left
window.addEventListener("pageshow", function () {
  document.querySelectorAll("form").forEach(recount);
});

// Enter in a form submits it through its first submit button, the no-op one (value "none"): stop that here, so the
// page and its boxes stay as they are. Without scripts the server answers it with "Nothing was changed".
document.addEventListener("submit", function (e) {
  if (!(e.submitter && e.submitter.value === "none")) return;
  e.preventDefault();
  var live = e.target.querySelector("[data-live]");   // say why, politely, rather than ignore the key
  if (live) {
    live.textContent = "";
    setTimeout(function () { live.textContent = live.getAttribute("data-live"); }, 50);
  }
});
