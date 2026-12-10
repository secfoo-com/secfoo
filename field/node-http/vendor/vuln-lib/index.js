"use strict";

function unsafeEvalHelper(input) {
  return `evaluated:${String(input)}`;
}

function unusedDeserialHelper(payload) {
  return `deserialized:${String(payload)}`;
}

module.exports = {
  unsafeEvalHelper,
  unusedDeserialHelper,
};
