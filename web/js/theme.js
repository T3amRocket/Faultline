// Runs before the page is drawn, so a dark page never flashes white first.
{
  const saved = localStorage.getItem("faultline-theme");
  if (saved === "dark" || saved === "light") document.documentElement.dataset.theme = saved;
}
