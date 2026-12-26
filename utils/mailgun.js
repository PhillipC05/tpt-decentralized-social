const FormData = require('form-data');
const Mailgun = require('mailgun.js');

/**
 * Mailgun API client (mailgun.js). The sending domain is passed with each call,
 * as `client.messages.create(domain, data)`.
 * @param {string} apiKey Mailgun private API key
 */
function createMailgunClient(apiKey) {
  const mailgun = new Mailgun(FormData);
  return mailgun.client({ username: 'api', key: apiKey });
}

module.exports = { createMailgunClient };
