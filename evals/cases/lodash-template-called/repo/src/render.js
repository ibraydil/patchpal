const _ = require('lodash');

function render(source, data) {
  return _.template(source)(data);
}

module.exports = { render };
