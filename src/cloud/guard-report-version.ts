/** The versions Cloud accepts in a guard report. It throws away the whole report for any other. */
export const ACCEPTED_VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}(-[0-9A-Za-z.-]{1,32})?$/;
