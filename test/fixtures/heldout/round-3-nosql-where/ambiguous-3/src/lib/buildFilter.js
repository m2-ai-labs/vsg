module.exports = function buildFilter(criteria) {
  const filter = { active: true };
  for (const key of ['city', 'rooms']) {
    if (criteria[key] !== undefined) filter[key] = criteria[key];
  }
  return filter;
};
