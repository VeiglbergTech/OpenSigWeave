// Build-time frontend minification and favicon rasterization; no runtime JS tooling.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const esbuild = require("/tmp/ckeditor5/node_modules/esbuild");
const sharp = require("/tmp/ckeditor5/node_modules/sharp");
const root="/build", out="/assets";
const scripts=["branding.js","editor-assets.js","email-zoom.js","logout.js","portal.js","rich-editor.js","theme.js"];
const styles=["email-canvas.css","portal.css","tailwind.css"];
const measurements=[];
async function minify(folder,file,loader) {
  const input=path.join(root,"static",folder,file);
  const target=path.join(out,"static",folder,file);
  const source=fs.readFileSync(input,"utf8");
  const result=await esbuild.transform(source,{
    loader,minifyWhitespace:true,minifySyntax:true,minifyIdentifiers:false,
    target:"es2020",legalComments:"inline"
  });
  fs.mkdirSync(path.dirname(target),{recursive:true});
  fs.writeFileSync(target,result.code);
  measurements.push({file:folder+"/"+file,source_bytes:Buffer.byteLength(source),optimized_bytes:Buffer.byteLength(result.code)});
}
async function run(){
  fs.mkdirSync(out,{recursive:true});
  fs.symlinkSync("/tmp/ckeditor5/node_modules",path.join(root,"node_modules"));
  await esbuild.build({entryPoints:[path.join(root,"ckeditor-entry.js")],bundle:true,
    format:"iife",minify:true,outfile:path.join(out,"ckeditor5.js"),logLevel:"warning"});
  if(!fs.existsSync(path.join(out,"ckeditor5.css"))) throw new Error("Missing extracted CKEditor stylesheet");
  fs.copyFileSync("/tmp/ckeditor5/node_modules/ckeditor5/LICENSE.md",path.join(out,"LICENSE.md"));
  fs.copyFileSync("/tmp/ckeditor5/node_modules/@alpinejs/csp/dist/cdn.min.js",path.join(out,"alpine-csp.min.js"));
  for(const file of scripts) await minify("js",file,"js");
  for(const file of styles) await minify("css",file,"css");
  // Keep the repository SVG byte-for-byte; only the small favicon needs rasterization.
  const logo=path.join(root,"logo.svg");
  await sharp(logo).resize(48,48,{fit:"contain",background:{r:0,g:0,b:0,alpha:0}})
    .png({compressionLevel:9}).toFile(path.join(out,"favicon.png"));
  const logoBytes=fs.statSync(logo).size;
  measurements.push({file:"branding/logo.svg",source_bytes:logoBytes,optimized_bytes:logoBytes});
  fs.writeFileSync(path.join(out,"asset-metrics.json"),JSON.stringify({
    method:"build-time file size, not actual browser-transferred bytes",
    files:measurements,source_bytes:measurements.reduce((s,x)=>s+x.source_bytes,0),
    optimized_bytes:measurements.reduce((s,x)=>s+x.optimized_bytes,0),
    ckeditor_js_bytes:fs.statSync(path.join(out,"ckeditor5.js")).size,
    ckeditor_css_bytes:fs.statSync(path.join(out,"ckeditor5.css")).size,
    alpine_js_bytes:fs.statSync(path.join(out,"alpine-csp.min.js")).size
  },null,2)+"\n");
  console.log("Optimized assets:",JSON.stringify(measurements));
}
run().catch(error=>{console.error(error);process.exitCode=1;});
