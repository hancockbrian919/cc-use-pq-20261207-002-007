import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';

let count=0;
for (const dir of ['chronicle','test']) {
  for (const file of readdirSync(dir,{recursive:true}).filter(name=>name.endsWith('.js'))) {
    const scan=spawnSync(process.execPath,['--check',join(dir,file)],{stdio:'inherit'});
    if(scan.error)throw scan.error;
    if(scan.status!==0)process.exit(scan.status??1);
    count++;
  }
}
console.log('JavaScript checked:',count);
