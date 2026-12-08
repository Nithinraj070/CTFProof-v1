const base = import.meta.env.BASE_URL.replace(/\/$/, "");
export const route = (path = "") => base + "/" + path;
export const repository = "https://github.com/Nithinraj070/CTFProof-v1";
export const releases = repository + "/releases";
export const docs = repository + "/blob/main/docs/";
export const navigation = [
  { href: route("download/"), label: "Download" },
  { href: route("quick-start/"), label: "Quick start" },
  { href: route("security/"), label: "Security" },
  { href: route("releases/"), label: "Releases" },
];
