import merge from 'lodash/merge';

export function withDefaults(options) {
  return merge({ retries: 3 }, options);
}
