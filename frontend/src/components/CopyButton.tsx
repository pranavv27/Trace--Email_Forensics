import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useToast } from './Toast';

export const CopyButton: React.FC<{ value: string; label?: string; className?: string }> = ({
  value,
  label,
  className = '',
}) => {
  const [copied, setCopied] = useState(false);
  const { toast } = useToast();

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(value);
    setCopied(true);
    toast(`Copied ${label || value} to clipboard`, 'success');
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={`Copy ${value}`}
      className={`inline-flex items-center gap-1 text-[#929EAA] hover:text-[#E8EDF2] transition-colors ${className}`}
    >
      {copied ? <Check className="w-3 h-3 text-[#36C98F]" /> : <Copy className="w-3 h-3" />}
    </button>
  );
};
