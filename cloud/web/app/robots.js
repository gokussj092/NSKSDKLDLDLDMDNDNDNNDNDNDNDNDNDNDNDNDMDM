export default function robots(){
  // Google-adstxt must be able to crawl /app-ads.txt even while the site
  // itself stays noindex; a blanket "Disallow: /" made AdMob ignore the
  // file and left the app unverified / limited ad serving.
  const adsTxt=[
    {userAgent:"Google-adstxt",allow:"/app-ads.txt"},
    {userAgent:"Mediapartners-Google",allow:"/app-ads.txt"},
  ];
  if(process.env.CLOUD_PUBLIC_SITE_INDEX!=="true")
    return {rules:[...adsTxt,{userAgent:"*",disallow:"/"}]};
  return {rules:[...adsTxt,{userAgent:"*",allow:"/",disallow:["/admin/","/api/admin/"]}]};
}
