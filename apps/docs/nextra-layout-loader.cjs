// Nextra 4.6.1 separates children before validating the remaining theme options.
// https://github.com/shuding/nextra/issues/5036
module.exports = function nextraLayout(source) {
  const validation = 'LayoutPropsSchema.safeParse(themeConfig)';
  if (source.split(validation).length !== 2) {
    throw new Error('Nextra layout changed. Review or remove the children compatibility loader.');
  }
  return source.replace(validation, 'LayoutPropsSchema.omit({ children: true }).safeParse(themeConfig)');
};
