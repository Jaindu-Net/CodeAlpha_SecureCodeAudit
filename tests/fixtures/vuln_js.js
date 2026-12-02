// Deliberately vulnerable JavaScript fixture (NEVER EXECUTE).
const { exec } = require("child_process");

const API_SECRET = "DemoFixtureSecretKey1122334455667788";

function renderBanner(userHtml) {
  document.getElementById("banner").innerHTML = userHtml;
}

function runCommand(arg) {
  exec("ls " + arg);
  return eval("1 + " + arg);
}
