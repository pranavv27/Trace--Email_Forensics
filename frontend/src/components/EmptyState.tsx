import React from 'react';
import { LucideIcon, Shield } from 'lucide-react';

interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description: string;
  action?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon: Icon = Shield,
  title,
  description,
  action,
}) => {
  return (
    <div className="flex flex-col items-center justify-center py-10 px-4 text-center">
      <div className="w-10 h-10 rounded-lg border border-[#27313B] bg-[#1B222B] flex items-center justify-center mb-3 text-[#929EAA]">
        <Icon className="w-5 h-5" />
      </div>
      <div className="text-sm font-medium text-[#E8EDF2]">{title}</div>
      <p className="text-xs text-[#929EAA] max-w-md mt-1">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
};
