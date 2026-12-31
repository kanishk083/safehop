// Demo source for Safehop reachability. Never run it: event-stream 3.3.6 pulls in malware.
const _ = require("lodash");
const es = require("event-stream");

module.exports = { pick: _.pick, through: es.through };
