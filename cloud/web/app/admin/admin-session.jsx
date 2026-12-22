"use client";
// Hard navigation on purpose: after a deploy, an already-open tab can hold
// stale Next.js chunks and client-side router.replace() can fail or loop.
// A full replace loads the current login page once and drops the dead page
// (and its polling intervals) from history.
let redirecting=false;
export function redirectToAdminLogin(){
 if(typeof window==="undefined"||redirecting)return;
 if(window.location.pathname==="/admin/login")return;
 redirecting=true;
 window.location.replace("/admin/login?expired=1");
}
export function redirectToStaffPassword(){
 if(typeof window==="undefined"||redirecting)return;
 if(window.location.pathname==="/admin/staff-password")return;
 redirecting=true;
 window.location.replace("/admin/staff-password");
}
