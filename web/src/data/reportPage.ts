export const REPORT_PAGE_SIZE=24000;
export function reportPageBounds(text:string,page:number):[number,number]{
  const boundary=(offset:number)=>{
    const value=Math.min(text.length,offset);
    const prior=text.charCodeAt(value-1),next=text.charCodeAt(value);
    return prior>=0xd800&&prior<=0xdbff&&next>=0xdc00&&next<=0xdfff?value+1:value;
  };
  return [boundary(page*REPORT_PAGE_SIZE),boundary((page+1)*REPORT_PAGE_SIZE)];
}
