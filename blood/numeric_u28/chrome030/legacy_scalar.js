  function vlq(n) { n=Math.max(0,Math.floor(n)); const a=[n&0x7f];
    while ((n >>>= 7)>0) a.unshift((n&0x7f)|0x80);
    return a;
  }
