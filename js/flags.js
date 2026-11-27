(function () {
  "use strict";

  function isHearsay(el) {
    return el.getAttribute("data-hearsay") === "true";
  }

  function hideClaim(id) {
    var nodes = document.querySelectorAll('[data-claim="' + id + '"]');
    if (!nodes.length) {
      return;
    }
    var i;
    for (i = 0; i < nodes.length; i++) {
      if (isHearsay(nodes[i])) {
        return;
      }
    }
    if (document.querySelector('[data-hidden-claim="' + id + '"]')) {
      return;
    }
    for (i = 0; i < nodes.length; i++) {
      nodes[i].setAttribute("hidden", "");
      nodes[i].classList.add("is-hidden-claim");
    }
    var note = document.createElement("p");
    note.className = "claim-hidden-note";
    note.setAttribute("data-hidden-claim", id);
    note.textContent =
      "A flagged statement on this page (claim " +
      id +
      ") is hidden pending review.";
    nodes[0].parentNode.insertBefore(note, nodes[0]);
  }

  function applyList(data) {
    var list = (data && data.claims) || [];
    var i;
    for (i = 0; i < list.length; i++) {
      var id = list[i] && list[i].id;
      if (id) {
        hideClaim(id);
      }
    }
  }

  function load() {
    fetch("hidden-claims.json", { credentials: "same-origin" })
      .then(function (res) {
        if (!res.ok) {
          return null;
        }
        return res.json();
      })
      .then(function (data) {
        if (data) {
          applyList(data);
        }
      })
      .catch(function () {
        // File missing or blocked. Leave the page as written.
      });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", load);
  } else {
    load();
  }
})();
