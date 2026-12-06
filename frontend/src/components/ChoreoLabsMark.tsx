// The Choreo Labs mark, drawn in the current text colour so it follows the theme
export function ChoreoLabsMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="-4.93 0 200 200" fill="currentColor" aria-hidden="true" focusable="false">
      <ellipse cx="105.83" cy="5.61" rx="31.84" ry="5.61" />
      <ellipse cx="141.93" cy="30.49" rx="29.37" ry="11.66" />
      <ellipse cx="159.87" cy="63.90" rx="30.27" ry="13.68" />
      <ellipse cx="41.03" cy="66.82" rx="24.89" ry="11.66" />
      <ellipse cx="30.49" cy="100.00" rx="30.49" ry="13.90" />
      <ellipse cx="41.03" cy="133.18" rx="24.89" ry="11.66" />
      <ellipse cx="159.87" cy="136.10" rx="30.27" ry="13.68" />
      <ellipse cx="141.93" cy="169.51" rx="29.37" ry="11.66" />
      <ellipse cx="105.83" cy="194.39" rx="31.84" ry="5.61" />
    </svg>
  );
}
