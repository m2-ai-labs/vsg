Cypress.Commands.add('askModel', (body) => {
  cy.request({
    method: 'POST',
    url: 'https://api.anthropic.com/v1/messages',
    headers: { 'x-api-key': 'sk-ant-api03-NotARealKey_Q7-ZmNotARealKey_Q7-ZmNotARealKey_Q7-ZmNotARealKey_Q7-ZmNotARealKey_Q7-ZmNotAR', 'anthropic-version': '2023-06-01' },
    body,
  });
});
